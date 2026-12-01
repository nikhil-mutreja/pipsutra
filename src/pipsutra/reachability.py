from __future__ import annotations

import ast
from importlib import metadata
from pathlib import Path

from packaging.utils import canonicalize_name

from pipsutra.discovery import _metadata_search_paths
from pipsutra.models import Inventory, VulnerabilityFinding
from pipsutra.static_analysis import _EXCLUDED, _matches_exclude

_COMMON_IMPORT_ALIASES: dict[str, set[str]] = {
    "pillow": {"PIL"},
    "pyyaml": {"yaml"},
    "beautifulsoup4": {"bs4"},
    "scikit-learn": {"sklearn"},
    "python-dateutil": {"dateutil"},
    "pycryptodome": {"Crypto"},
    "opencv-python": {"cv2"},
    "attrs": {"attr", "attrs"},
    "msgpack": {"msgpack"},
}


def collect_project_imports(
    project_path: str | Path,
    *,
    exclude_patterns: list[str] | None = None,
) -> tuple[dict[str, list[str]], bool]:
    """Collect statically identifiable top-level imports mapped to file:line."""
    root = Path(project_path).expanduser().resolve()
    imports: dict[str, list[str]] = {}
    had_errors = False
    extra_excludes = exclude_patterns or []

    for path in root.rglob("*.py"):
        relative = path.relative_to(root)
        if any(part in _EXCLUDED for part in relative.parts):
            continue
        if extra_excludes and _matches_exclude(relative, extra_excludes):
            continue
        try:
            source = path.read_text(encoding="utf-8")
            tree = ast.parse(source, filename=relative.as_posix())
        except (OSError, UnicodeError, SyntaxError):
            had_errors = True
            continue

        rel_str = relative.as_posix()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".", 1)[0].lower()
                    loc = f"{rel_str}:{node.lineno} (import {alias.name})"
                    imports.setdefault(top, []).append(loc)
            elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                top = node.module.split(".", 1)[0].lower()
                loc = f"{rel_str}:{node.lineno} (from {node.module} import ...)"
                imports.setdefault(top, []).append(loc)

    return imports, had_errors


def _top_level_map(environment_path: Path) -> dict[str, set[str]]:
    mapping: dict[str, set[str]] = {}
    search_paths = _metadata_search_paths(environment_path)
    if not search_paths:
        return mapping
    for dist in metadata.distributions(path=search_paths):
        name = dist.metadata["Name"]
        if not name:
            continue
        norm = canonicalize_name(name)
        top_level = dist.read_text("top_level.txt")
        if top_level:
            mods = {
                line.strip().lower()
                for line in top_level.splitlines()
                if line.strip() and not line.startswith("#")
            }
            if mods:
                mapping[norm] = mods
    return mapping


def _candidate_modules(
    package_name: str, env_top_level: dict[str, set[str]]
) -> set[str]:
    norm = canonicalize_name(package_name)
    candidates = {norm.replace("-", "_").lower()}
    if norm in _COMMON_IMPORT_ALIASES:
        candidates.update(m.lower() for m in _COMMON_IMPORT_ALIASES[norm])
    if norm in env_top_level:
        candidates.update(env_top_level[norm])
    return candidates


def annotate_reachability(
    vulnerabilities: list[VulnerabilityFinding],
    inventory: Inventory,
    *,
    exclude_patterns: list[str] | None = None,
) -> list[VulnerabilityFinding]:
    """Annotate vulnerabilities with static import usage signals.

    Distinguishes usage_detected, no_usage_detected (for direct deps when all
    files parsed cleanly), and unknown (transitive deps or parse errors).
    """
    if not vulnerabilities:
        return vulnerabilities

    project_imports, had_errors = collect_project_imports(
        inventory.project_path, exclude_patterns=exclude_patterns
    )
    env_top_level = _top_level_map(Path(inventory.environment_path))
    pkg_by_name = {pkg.normalized_name: pkg for pkg in inventory.packages}

    annotated: list[VulnerabilityFinding] = []
    for vf in vulnerabilities:
        norm = canonicalize_name(vf.package)
        candidates = _candidate_modules(norm, env_top_level)
        locs: list[str] = []
        for mod in sorted(candidates):
            locs.extend(project_imports.get(mod, []))
        unique_locs = list(dict.fromkeys(locs))[:10]

        pkg = pkg_by_name.get(norm)
        is_direct = pkg.direct if pkg is not None else False

        if unique_locs:
            status = "usage_detected"
        elif is_direct and not had_errors:
            status = "no_usage_detected"
        else:
            status = "unknown"

        annotated.append(
            vf.model_copy(
                update={
                    "reachability_status": status,
                    "usage_locations": unique_locs,
                }
            )
        )
    return annotated
