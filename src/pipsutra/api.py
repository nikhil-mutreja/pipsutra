from __future__ import annotations

import sys
from pathlib import Path
from typing import Literal

from pipsutra._version import __version__
from pipsutra.discovery import build_inventory
from pipsutra.licenses import inspect_licenses
from pipsutra.models import Inventory, ScanReport
from pipsutra.reachability import annotate_reachability
from pipsutra.remediation import build_remediation_suggestions
from pipsutra.risk import calculate_risk
from pipsutra.static_analysis import scan_python_source
from pipsutra.vulnerability import OsvQueryResult, query_osv, query_osv_detailed

_DEFAULT_QUERY_OSV = query_osv


def build_inventory_report(
    project: str | Path = ".", environment: str | Path | None = None
) -> Inventory:
    selected_environment = Path(environment) if environment else Path(sys.prefix)
    return build_inventory(project, selected_environment)


def scan_project(
    project: str | Path = ".",
    environment: str | Path | None = None,
    *,
    check_vulnerabilities: bool = True,
    check_static: bool = True,
    network_timeout: float = 15.0,
    offline: bool = False,
    use_cache: bool = True,
    cache_dir: str | Path | None = None,
    exclude_patterns: list[str] | None = None,
    license_allowlist: list[str] | None = None,
    license_denylist: list[str] | None = None,
) -> ScanReport:
    inventory = build_inventory_report(project, environment)
    errors: list[str] = []
    checks = {
        "inventory": (
            "completed" if inventory.discovery_status == "complete" else "partial"
        )
    }

    osv_cache_hits = 0
    osv_unknown_packages: list[str] = []
    package_statuses: dict[
        str, Literal["vulnerable", "unaffected", "unknown", "skipped"]
    ] = {}

    if check_vulnerabilities:
        relevant_packages = [
            package
            for package in inventory.packages
            if package.direct
            or package.dependency_depth is not None
            or package.resolution_source == "lockfile"
        ]
        resolved_cache = Path(cache_dir).expanduser() if cache_dir else None
        if (
            query_osv is not _DEFAULT_QUERY_OSV
            and not offline
            and resolved_cache is None
        ):
            # Preserve monkeypatch compatibility for tests patching query_osv.
            vulnerabilities, osv_errors = query_osv(
                relevant_packages, timeout=network_timeout
            )
            osv_result = OsvQueryResult(findings=vulnerabilities, errors=osv_errors)
            vuln_pkgs = {v.package.lower().replace("_", "-") for v in vulnerabilities}
            for pkg in relevant_packages:
                if osv_errors:
                    package_statuses[pkg.normalized_name] = "unknown"
                elif pkg.normalized_name in vuln_pkgs:
                    package_statuses[pkg.normalized_name] = "vulnerable"
                else:
                    package_statuses[pkg.normalized_name] = "unaffected"
        else:
            osv_result = query_osv_detailed(
                relevant_packages,
                timeout=network_timeout,
                use_cache=use_cache,
                cache_dir=resolved_cache,
                offline=offline,
            )
            vulnerabilities = osv_result.findings
            osv_errors = osv_result.errors
            osv_cache_hits = osv_result.cache_hits
            osv_unknown_packages = osv_result.unknown_packages
            package_statuses = dict(osv_result.package_statuses)

        errors.extend(osv_errors)
        if not osv_errors:
            checks["osv"] = "completed"
        elif any(
            status in {"vulnerable", "unaffected"}
            for status in package_statuses.values()
        ):
            checks["osv"] = "partial"
        else:
            checks["osv"] = "failed"
    else:
        vulnerabilities = []
        checks["osv"] = "skipped"
        for pkg in inventory.packages:
            package_statuses[pkg.normalized_name] = "skipped"

    updated_packages = [
        pkg.model_copy(
            update={
                "vulnerability_status": package_statuses.get(
                    pkg.normalized_name,
                    "skipped" if not check_vulnerabilities else "unknown",
                )
            }
        )
        for pkg in inventory.packages
    ]
    inventory = inventory.model_copy(update={"packages": updated_packages})

    if check_static:
        static_findings, static_warnings = scan_python_source(
            inventory.project_path, exclude_patterns=exclude_patterns
        )
        inventory.warnings.extend(static_warnings)
        checks["static_analysis"] = "partial" if static_warnings else "completed"
        if vulnerabilities:
            vulnerabilities = annotate_reachability(
                vulnerabilities, inventory, exclude_patterns=exclude_patterns
            )
    else:
        static_findings = []
        checks["static_analysis"] = "skipped"

    if vulnerabilities:
        vulnerabilities = build_remediation_suggestions(vulnerabilities, inventory)

    licenses = inspect_licenses(
        inventory,
        allowlist=license_allowlist,
        denylist=license_denylist,
    )

    risk = calculate_risk(vulnerabilities, static_findings)
    incomplete_checks = [
        name for name, status in checks.items() if status != "completed"
    ]
    if incomplete_checks:
        reason = ", ".join(incomplete_checks)
        risk = risk.model_copy(
            update={
                "level": "UNKNOWN",
                "explanation": (
                    risk.explanation
                    + f" Coverage is incomplete; check status: {reason}."
                ),
            }
        )

    return ScanReport(
        tool_version=__version__,
        project_path=inventory.project_path,
        environment_path=inventory.environment_path,
        inventory=inventory,
        vulnerabilities=vulnerabilities,
        static_findings=static_findings,
        risk=risk,
        checks=checks,
        errors=errors,
        offline=offline,
        osv_cache_hits=osv_cache_hits,
        osv_unknown_packages=osv_unknown_packages,
        licenses=licenses,
    )
