from __future__ import annotations

import json
import re
import tomllib
from collections.abc import Iterable
from importlib import metadata
from pathlib import Path
from typing import Any

from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name

from pipsutra.models import Dependency, DependencyEdge, Inventory, Package


def _parse_requirement(
    raw: str, *, source: str, group: str = "main"
) -> Dependency | None:
    value = raw.strip()
    if not value or value.startswith("#"):
        return None
    if value.startswith(("-r ", "--requirement ", "-c ", "--constraint ")):
        raise ValueError(
            f"Nested requirements and constraints are not supported: {value}"
        )
    if value.startswith(("-e ", "--editable ")):
        raise ValueError(f"Editable/VCS requirements are not supported: {value}")
    try:
        requirement = Requirement(value)
    except InvalidRequirement as exc:
        raise ValueError(f"Invalid requirement {value!r}: {exc}") from exc

    if requirement.url and requirement.url.startswith(("git+", "hg+", "svn+", "bzr+")):
        raise ValueError(f"VCS requirements are not supported: {value}")

    active = requirement.marker is None or requirement.marker.evaluate()

    return Dependency(
        name=requirement.name,
        normalized_name=canonicalize_name(requirement.name),
        specifier=str(requirement.specifier),
        source=source,
        group=group,
        marker=str(requirement.marker) if requirement.marker else None,
        active=active,
    )


def _join_continuation_lines(lines: list[str]) -> list[tuple[int, str]]:
    """Join backslash-continued lines while preserving the starting line number."""
    joined: list[tuple[int, str]] = []
    buffer = ""
    start_line = 1
    for line_number, raw_line in enumerate(lines, start=1):
        stripped = raw_line.rstrip()
        if not buffer:
            start_line = line_number
        if stripped.endswith("\\"):
            buffer += stripped[:-1].rstrip() + " "
            continue
        buffer += raw_line
        joined.append((start_line, buffer))
        buffer = ""
    if buffer:
        joined.append((start_line, buffer))
    return joined


def discover_requirements(path: Path) -> list[Dependency]:
    dependencies: list[Dependency] = []
    raw_lines = path.read_text(encoding="utf-8").splitlines()
    for line_number, line in _join_continuation_lines(raw_lines):
        # Strip inline comments only when separated by whitespace.
        content = line.split(" #", maxsplit=1)[0].strip()
        if not content or content.startswith("#"):
            continue
        if content.startswith(
            (
                "--index-url",
                "-i ",
                "--extra-index-url",
                "--trusted-host",
                "--find-links",
                "-f ",
                "--no-index",
                "--pre",
                "--only-binary",
                "--no-binary",
                "--require-hashes",
                "--prefer-binary",
                "--no-deps",
                "--platform",
                "--python-version",
                "--implementation",
                "--abi",
            )
        ):
            continue
        content = re.sub(r"\s+--hash(?:=|\s+)\S+", "", content).strip()
        if not content:
            continue
        try:
            dependency = _parse_requirement(
                content, source=f"{path.name}:{line_number}"
            )
        except ValueError as exc:
            raise ValueError(f"{path}:{line_number}: {exc}") from exc
        if dependency is not None:
            dependencies.append(dependency)
    return dependencies


def _poetry_spec_to_str(spec: Any) -> str:
    if isinstance(spec, str):
        return "" if spec == "*" else spec
    if isinstance(spec, dict):
        version = spec.get("version", "")
        return "" if version == "*" else str(version)
    return ""


def discover_pyproject(path: Path) -> list[Dependency]:
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as exc:
        raise ValueError(f"Malformed {path.name}: {exc}") from exc

    project = data.get("project", {})
    if not isinstance(project, dict):
        raise ValueError(f"Malformed {path.name}: [project] must be a table")
    dependencies: list[Dependency] = []

    raw_deps = project.get("dependencies", [])
    if not isinstance(raw_deps, list):
        raise ValueError(
            f"Malformed {path.name}: [project].dependencies must be a list"
        )
    for raw in raw_deps:
        dependency = _parse_requirement(
            str(raw), source="pyproject.toml:[project].dependencies"
        )
        if dependency:
            dependencies.append(dependency)

    opt_deps = project.get("optional-dependencies", {})
    if isinstance(opt_deps, dict):
        for group, values in opt_deps.items():
            if not isinstance(values, list):
                continue
            for raw in values:
                dependency = _parse_requirement(
                    str(raw),
                    source=f"pyproject.toml:[project].optional-dependencies.{group}",
                    group=str(group),
                )
                if dependency:
                    dependencies.append(dependency)

    # PEP 735 dependency-groups
    dep_groups = data.get("dependency-groups", {})
    if isinstance(dep_groups, dict):
        for group, values in dep_groups.items():
            if not isinstance(values, list):
                continue
            for item in values:
                if isinstance(item, str):
                    dependency = _parse_requirement(
                        item,
                        source=f"pyproject.toml:[dependency-groups].{group}",
                        group=str(group),
                    )
                    if dependency:
                        dependencies.append(dependency)

    # Poetry [tool.poetry.dependencies] and groups
    poetry = data.get("tool", {}).get("poetry", {})
    if isinstance(poetry, dict):
        poetry_deps = poetry.get("dependencies", {})
        if isinstance(poetry_deps, dict):
            for name, spec in poetry_deps.items():
                if str(name).lower() == "python":
                    continue
                if isinstance(spec, dict) and spec.get("optional"):
                    group_name = "optional"
                else:
                    group_name = "main"
                spec_str = _poetry_spec_to_str(spec)
                dependencies.append(
                    Dependency(
                        name=str(name),
                        normalized_name=canonicalize_name(str(name)),
                        specifier=spec_str,
                        source="pyproject.toml:[tool.poetry.dependencies]",
                        group=group_name,
                    )
                )
        poetry_groups = poetry.get("group", {})
        if isinstance(poetry_groups, dict):
            for group_name, group_data in poetry_groups.items():
                if not isinstance(group_data, dict):
                    continue
                g_deps = group_data.get("dependencies", {})
                if isinstance(g_deps, dict):
                    for name, spec in g_deps.items():
                        if str(name).lower() == "python":
                            continue
                        dependencies.append(
                            Dependency(
                                name=str(name),
                                normalized_name=canonicalize_name(str(name)),
                                specifier=_poetry_spec_to_str(spec),
                                source=(
                                    "pyproject.toml:[tool.poetry.group."
                                    f"{group_name}.dependencies]"
                                ),
                                group=str(group_name),
                            )
                        )

    return dependencies


def discover_poetry_lock(
    path: Path,
) -> tuple[list[Package], list[DependencyEdge], list[str]]:
    """Parse poetry.lock into resolved packages and dependency edges."""
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as exc:
        raise ValueError(f"Malformed {path.name}: {exc}") from exc

    raw_packages = data.get("package", [])
    if not isinstance(raw_packages, list):
        raise ValueError(f"Malformed {path.name}: [[package]] must be an array")

    packages: list[Package] = []
    edges: list[DependencyEdge] = []
    warnings: list[str] = []
    seen: set[tuple[str, str]] = set()

    for entry in raw_packages:
        if not isinstance(entry, dict):
            warnings.append(f"{path.name}: skipped non-table package entry.")
            continue
        name = entry.get("name")
        version = entry.get("version")
        if not isinstance(name, str) or not isinstance(version, str) or not name:
            warnings.append(f"{path.name}: package entry missing name or version.")
            continue
        normalized = canonicalize_name(name)
        key = (normalized, version)
        if key in seen:
            continue
        seen.add(key)
        packages.append(
            Package(
                name=name,
                normalized_name=normalized,
                version=version,
                location=str(path),
                resolution_source="lockfile",
            )
        )
        deps = entry.get("dependencies", {})
        if isinstance(deps, dict):
            for child_name, req_spec in deps.items():
                child_norm = canonicalize_name(str(child_name))
                edges.append(
                    DependencyEdge(
                        parent=normalized,
                        child=child_norm,
                        requirement=str(req_spec) if req_spec is not None else None,
                    )
                )

    return packages, edges, warnings


def discover_uv_lock(
    path: Path,
) -> tuple[list[Package], list[DependencyEdge], list[str]]:
    """Parse uv.lock into resolved packages and dependency edges."""
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as exc:
        raise ValueError(f"Malformed {path.name}: {exc}") from exc

    raw_packages = data.get("package", [])
    if not isinstance(raw_packages, list):
        raise ValueError(f"Malformed {path.name}: [[package]] must be an array")

    packages: list[Package] = []
    edges: list[DependencyEdge] = []
    warnings: list[str] = []
    seen: set[tuple[str, str]] = set()

    for entry in raw_packages:
        if not isinstance(entry, dict):
            warnings.append(f"{path.name}: skipped non-table package entry.")
            continue
        name = entry.get("name")
        version = entry.get("version")
        if not isinstance(name, str) or not isinstance(version, str) or not name:
            # Some uv.lock workspace root entries omit version if virtual; skip safely.
            continue
        # Skip virtual/editable project root itself if marked source = { virtual = "." }
        source = entry.get("source")
        if isinstance(source, dict) and "virtual" in source:
            continue

        normalized = canonicalize_name(name)
        key = (normalized, version)
        if key in seen:
            continue
        seen.add(key)
        packages.append(
            Package(
                name=name,
                normalized_name=normalized,
                version=version,
                location=str(path),
                resolution_source="lockfile",
            )
        )

        for dep_field in ("dependencies", "dev-dependencies", "optional-dependencies"):
            raw_deps = entry.get(dep_field)
            if isinstance(raw_deps, list):
                for dep_item in raw_deps:
                    if isinstance(dep_item, dict) and isinstance(
                        dep_item.get("name"), str
                    ):
                        edges.append(
                            DependencyEdge(
                                parent=normalized,
                                child=canonicalize_name(dep_item["name"]),
                                marker=dep_item.get("marker"),
                            )
                        )
            elif isinstance(raw_deps, dict):
                for group_deps in raw_deps.values():
                    if isinstance(group_deps, list):
                        for dep_item in group_deps:
                            if isinstance(dep_item, dict) and isinstance(
                                dep_item.get("name"), str
                            ):
                                edges.append(
                                    DependencyEdge(
                                        parent=normalized,
                                        child=canonicalize_name(dep_item["name"]),
                                        marker=dep_item.get("marker"),
                                    )
                                )

    return packages, edges, warnings


def discover_pipfile_lock(
    path: Path,
) -> tuple[list[Package], list[Dependency], list[str]]:
    """Parse Pipfile.lock (JSON) into resolved packages and declared entries."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"Malformed {path.name}: {exc}") from exc

    if not isinstance(data, dict):
        raise ValueError(f"Malformed {path.name}: root JSON value must be an object")

    packages: list[Package] = []
    declared: list[Dependency] = []
    warnings: list[str] = []
    seen: set[tuple[str, str]] = set()

    for section, group_name in (("default", "main"), ("develop", "dev")):
        entries = data.get(section, {})
        if not isinstance(entries, dict):
            continue
        for name, meta in entries.items():
            if not isinstance(meta, dict):
                warnings.append(
                    f"{path.name}: skipped invalid entry for {name} in {section}."
                )
                continue
            raw_version = str(meta.get("version", ""))
            marker = meta.get("markers")
            normalized = canonicalize_name(name)
            declared.append(
                Dependency(
                    name=name,
                    normalized_name=normalized,
                    specifier=raw_version,
                    source=f"Pipfile.lock:{section}",
                    group=group_name,
                    marker=str(marker) if marker else None,
                    active=True,
                )
            )
            if raw_version.startswith("=="):
                exact_version = raw_version[2:].strip()
                if exact_version and (normalized, exact_version) not in seen:
                    seen.add((normalized, exact_version))
                    packages.append(
                        Package(
                            name=name,
                            normalized_name=normalized,
                            version=exact_version,
                            location=str(path),
                            resolution_source="lockfile",
                        )
                    )
            else:
                warnings.append(
                    f"{path.name}: {name} in {section} does not have an exact "
                    f"pinned version ({raw_version!r})."
                )

    return packages, declared, warnings


def discover_declared(project_path: Path) -> tuple[list[Dependency], list[str]]:
    dependencies: list[Dependency] = []
    warnings: list[str] = []

    requirements_file = project_path / "requirements.txt"
    pyproject_file = project_path / "pyproject.toml"
    has_lockfile = any(
        (project_path / lock_name).is_file()
        for lock_name in ("poetry.lock", "uv.lock", "Pipfile.lock")
    )

    if requirements_file.is_file():
        dependencies.extend(discover_requirements(requirements_file))
    if pyproject_file.is_file():
        dependencies.extend(discover_pyproject(pyproject_file))
        pyproject_data = tomllib.loads(pyproject_file.read_text(encoding="utf-8"))
        dynamic_fields = pyproject_data.get("project", {}).get("dynamic", [])
        if any(
            field in {"dependencies", "optional-dependencies"}
            for field in dynamic_fields
        ):
            warnings.append(
                "Dynamic dependency fields in pyproject.toml are not resolved "
                "by PipSutra."
            )

    if (
        not requirements_file.is_file()
        and not pyproject_file.is_file()
        and not has_lockfile
    ):
        warnings.append(
            "No supported manifest or lockfile found "
            "(requirements.txt, pyproject.toml, poetry.lock, uv.lock, Pipfile.lock)."
        )

    # Keep separate source records but avoid exact duplicates.
    unique: dict[tuple[str, str, str], Dependency] = {}
    for dependency in dependencies:
        key = (
            dependency.normalized_name,
            dependency.specifier,
            dependency.group,
        )
        unique.setdefault(key, dependency)

    return list(unique.values()), warnings


def _distribution_requirements(dist: metadata.Distribution) -> Iterable[Requirement]:
    for raw in dist.requires or []:
        try:
            requirement = Requirement(raw)
        except InvalidRequirement:
            continue
        if requirement.marker is None or requirement.marker.evaluate():
            yield requirement


def _metadata_search_paths(environment_path: Path) -> list[str]:
    """Find site-packages directories for a venv or an explicit metadata path."""
    candidates = [
        *environment_path.glob("lib/python*/site-packages"),
        environment_path / "Lib" / "site-packages",
        environment_path,
    ]
    return [str(path) for path in candidates if path.is_dir()]


def discover_installed(
    environment_path: Path,
) -> tuple[list[Package], list[DependencyEdge]]:
    # importlib.metadata reads distribution metadata from site-packages. It does
    # not import or execute the distributions' Python modules.
    search_paths = _metadata_search_paths(environment_path)
    distributions = list(metadata.distributions(path=search_paths))
    by_name: dict[str, metadata.Distribution] = {}
    packages: list[Package] = []

    for dist in distributions:
        name = dist.metadata["Name"]
        version = dist.version
        if not name or not version:
            continue
        normalized = canonicalize_name(name)
        by_name[normalized] = dist
        packages.append(
            Package(
                name=name,
                normalized_name=normalized,
                version=version,
                location=str(dist.locate_file("")),
                resolution_source="installed",
            )
        )

    edges: list[DependencyEdge] = []
    for parent_name, dist in by_name.items():
        for requirement in _distribution_requirements(dist):
            child_name = canonicalize_name(requirement.name)
            if child_name in by_name:
                edges.append(
                    DependencyEdge(
                        parent=parent_name,
                        child=child_name,
                        requirement=str(requirement),
                        marker=str(requirement.marker) if requirement.marker else None,
                    )
                )

    return packages, edges


def build_inventory(
    project_path: str | Path, environment_path: str | Path
) -> Inventory:
    project = Path(project_path).expanduser().resolve()
    environment = Path(environment_path).expanduser().resolve()

    if not project.exists() or not project.is_dir():
        raise ValueError(f"Project directory does not exist: {project}")
    if not environment.exists() or not environment.is_dir():
        raise ValueError(f"Environment directory does not exist: {environment}")

    declared, warnings = discover_declared(project)
    installed_packages, installed_edges = discover_installed(environment)

    # Discover lockfiles if present.
    lockfiles_used: list[str] = []
    lockfile_packages: list[Package] = []
    lockfile_edges: list[DependencyEdge] = []

    poetry_lock = project / "poetry.lock"
    if poetry_lock.is_file():
        lockfiles_used.append("poetry.lock")
        pkgs, edges, lock_warnings = discover_poetry_lock(poetry_lock)
        lockfile_packages.extend(pkgs)
        lockfile_edges.extend(edges)
        warnings.extend(lock_warnings)

    uv_lock = project / "uv.lock"
    if uv_lock.is_file():
        lockfiles_used.append("uv.lock")
        pkgs, edges, lock_warnings = discover_uv_lock(uv_lock)
        lockfile_packages.extend(pkgs)
        lockfile_edges.extend(edges)
        warnings.extend(lock_warnings)

    pipfile_lock = project / "Pipfile.lock"
    if pipfile_lock.is_file():
        lockfiles_used.append("Pipfile.lock")
        pkgs, pipfile_declared, lock_warnings = discover_pipfile_lock(pipfile_lock)
        lockfile_packages.extend(pkgs)
        declared.extend(pipfile_declared)
        warnings.extend(lock_warnings)

    # Deduplicate declared dependencies after Pipfile.lock additions.
    unique_declared: dict[tuple[str, str, str], Dependency] = {}
    for dep in declared:
        unique_declared.setdefault((dep.normalized_name, dep.specifier, dep.group), dep)
    declared = list(unique_declared.values())

    # Merge installed and lockfile packages: installed is authoritative for the
    # environment, lockfile packages fill in unresolved-in-env packages, and
    # version mismatches are surfaced as warnings.
    merged_by_name: dict[str, Package] = {
        pkg.normalized_name: pkg for pkg in installed_packages
    }
    lockfile_names: set[str] = set()
    for lpkg in lockfile_packages:
        lockfile_names.add(lpkg.normalized_name)
        existing = merged_by_name.get(lpkg.normalized_name)
        if existing is None:
            merged_by_name[lpkg.normalized_name] = lpkg
        elif (
            existing.resolution_source == "installed"
            and existing.version != lpkg.version
        ):
            warnings.append(
                f"Version mismatch for {lpkg.normalized_name}: "
                f"installed={existing.version}, lockfile={lpkg.version}."
            )

    packages = list(merged_by_name.values())

    # Merge edges cleanly without duplicates.
    edge_map: dict[tuple[str, str], DependencyEdge] = {}
    for edge in [*installed_edges, *lockfile_edges]:
        if edge.parent in merged_by_name and edge.child in merged_by_name:
            edge_map.setdefault((edge.parent, edge.child), edge)
    edges = list(edge_map.values())

    direct_names = {
        item.normalized_name
        for item in declared
        if item.group == "main" and item.active
    }
    installed_names = {item.normalized_name for item in installed_packages}
    resolved_names = installed_names | lockfile_names
    missing = sorted(direct_names - resolved_names)

    # Compute transitive reachability from declared main dependencies.
    adjacency: dict[str, set[str]] = {}
    for edge in edges:
        adjacency.setdefault(edge.parent, set()).add(edge.child)

    depth: dict[str, int] = {}
    queue = [(name, 0) for name in sorted(direct_names & resolved_names)]
    while queue:
        node, current_depth = queue.pop(0)
        if node in depth and depth[node] <= current_depth:
            continue
        depth[node] = current_depth
        for child in sorted(adjacency.get(node, set())):
            if child not in depth or current_depth + 1 < depth[child]:
                queue.append((child, current_depth + 1))

    updated_packages = [
        package.model_copy(
            update={
                "direct": package.normalized_name in direct_names,
                "dependency_depth": depth.get(package.normalized_name),
            }
        )
        for package in packages
    ]

    if missing:
        warnings.append(
            "Some declared main dependencies are not installed or locked: "
            + ", ".join(missing)
        )

    return Inventory(
        project_path=str(project),
        environment_path=str(environment),
        declared_dependencies=declared,
        packages=sorted(updated_packages, key=lambda item: item.normalized_name),
        edges=sorted(edges, key=lambda item: (item.parent, item.child)),
        lockfiles_used=lockfiles_used,
        missing_declared=missing,
        warnings=warnings,
        discovery_status="partial" if warnings or missing else "complete",
    )
