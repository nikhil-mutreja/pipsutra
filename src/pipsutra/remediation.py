from __future__ import annotations

from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

from pipsutra.models import Inventory, RemediationSuggestion, VulnerabilityFinding


def _pick_suggested_version(
    current_version: str, fixed_versions: list[str]
) -> tuple[str | None, bool | None]:
    if not fixed_versions:
        return None, None
    try:
        curr = Version(current_version)
    except InvalidVersion:
        return fixed_versions[0], None

    parsed: list[tuple[Version, str]] = []
    for raw in fixed_versions:
        try:
            parsed.append((Version(raw), raw))
        except InvalidVersion:
            continue
    if not parsed:
        return fixed_versions[0], None

    parsed.sort(key=lambda item: item[0])
    above = [item for item in parsed if item[0] >= curr]
    chosen_ver, chosen_raw = above[0] if above else parsed[-1]
    is_major = chosen_ver.major > curr.major
    return chosen_raw, is_major


def build_remediation_suggestions(
    vulnerabilities: list[VulnerabilityFinding],
    inventory: Inventory,
) -> list[VulnerabilityFinding]:
    """Attach guidance-only remediation suggestions to vulnerability findings."""
    if not vulnerabilities:
        return vulnerabilities

    sources_by_pkg: dict[str, list[str]] = {}
    for dep in inventory.declared_dependencies:
        sources_by_pkg.setdefault(dep.normalized_name, []).append(dep.source)
    for lockfile in inventory.lockfiles_used:
        for pkg in inventory.packages:
            if pkg.resolution_source == "lockfile":
                sources_by_pkg.setdefault(pkg.normalized_name, []).append(lockfile)

    updated: list[VulnerabilityFinding] = []
    for vf in vulnerabilities:
        norm = canonicalize_name(vf.package)
        suggested, is_major = _pick_suggested_version(vf.version, vf.fixed_versions)
        manifest_sources = list(dict.fromkeys(sources_by_pkg.get(norm, [])))
        safe_range = f">={suggested}" if suggested else None

        if suggested:
            major_note = (
                " (major version change — review breaking changes)" if is_major else ""
            )
            source_note = (
                f" Update {', '.join(manifest_sources)}." if manifest_sources else ""
            )
            guidance = (
                f"Upgrade {vf.package} from {vf.version} to >={suggested}"
                f"{major_note}.{source_note}"
            )
        else:
            guidance = (
                f"No fixed version listed in OSV for {vf.package}=={vf.version} "
                f"({vf.vulnerability_id}); review advisory references."
            )

        remediation = RemediationSuggestion(
            package=vf.package,
            current_version=vf.version,
            suggested_version=suggested,
            safe_version_range=safe_range,
            is_major_upgrade=is_major,
            manifest_sources=manifest_sources,
            guidance=guidance,
        )
        updated.append(vf.model_copy(update={"remediation": remediation}))
    return updated
