from __future__ import annotations

from importlib import metadata
from pathlib import Path
from typing import Literal

from packaging.utils import canonicalize_name

from pipsutra.discovery import _metadata_search_paths
from pipsutra.models import Inventory, LicenseInfo


def _extract_license(
    dist: metadata.Distribution,
) -> tuple[str, str, Literal["HIGH", "MEDIUM", "LOW"]]:
    # 1. PEP 639 License-Expression
    expr = (
        dist.metadata["License-Expression"]
        if "License-Expression" in dist.metadata
        else None
    )
    if expr and expr.strip() and expr.strip().upper() != "UNKNOWN":
        return expr.strip(), "License-Expression", "HIGH"

    # 2. Classic License header
    raw_license = dist.metadata["License"] if "License" in dist.metadata else None
    if raw_license:
        first_line = raw_license.strip().splitlines()[0].strip()
        if first_line and first_line.upper() != "UNKNOWN" and len(first_line) <= 100:
            return first_line, "License", "MEDIUM"

    # 3. Trove classifiers
    classifiers = dist.metadata.get_all("Classifier") or []
    lic_classifiers = [
        c.split("::")[-1].strip() for c in classifiers if c.startswith("License ::")
    ]
    if lic_classifiers:
        return ", ".join(dict.fromkeys(lic_classifiers)), "Classifier", "MEDIUM"

    return "UNKNOWN", "missing", "LOW"


def _evaluate_license_status(
    license_name: str,
    *,
    allowlist: list[str],
    denylist: list[str],
) -> Literal["allowed", "denied", "unknown"]:
    if license_name == "UNKNOWN":
        return "unknown"
    lowered = license_name.lower()
    if any(denied.lower() in lowered for denied in denylist):
        return "denied"
    if allowlist:
        if any(allowed.lower() in lowered for allowed in allowlist):
            return "allowed"
        return "denied"
    return "allowed"


def inspect_licenses(
    inventory: Inventory,
    *,
    allowlist: list[str] | None = None,
    denylist: list[str] | None = None,
) -> list[LicenseInfo]:
    """Inspect dependency licenses from installed distribution metadata."""
    env_path = Path(inventory.environment_path)
    search_paths = _metadata_search_paths(env_path)
    dist_by_name: dict[str, metadata.Distribution] = {}
    if search_paths:
        for dist in metadata.distributions(path=search_paths):
            name = dist.metadata["Name"]
            if name:
                dist_by_name[canonicalize_name(name)] = dist

    allow = allowlist or []
    deny = denylist or []
    results: list[LicenseInfo] = []

    for pkg in inventory.packages:
        matched_dist = dist_by_name.get(pkg.normalized_name)
        conf: Literal["HIGH", "MEDIUM", "LOW"]
        if matched_dist is None:
            lic, source, conf = "UNKNOWN", "missing", "LOW"
        else:
            lic, source, conf = _extract_license(matched_dist)
        status = _evaluate_license_status(lic, allowlist=allow, denylist=deny)
        results.append(
            LicenseInfo(
                package=pkg.name,
                normalized_name=pkg.normalized_name,
                version=pkg.version,
                license=lic,
                source=source,
                confidence=conf,
                status=status,
            )
        )
    return results
