from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from pipsutra.models import ScanReport
from pipsutra.static_analysis import STATIC_RULES

SARIF_SCHEMA = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/"
    "Schemata/sarif-schema-2.1.0.json"
)
SARIF_VERSION = "2.1.0"


def _sarif_level(severity: str) -> str:
    upper = severity.upper()
    if upper in {"CRITICAL", "HIGH"}:
        return "error"
    if upper == "MEDIUM":
        return "warning"
    return "note"


def _relative_lockfile_uri(report: ScanReport, pkg_location: str | None) -> str | None:
    if not pkg_location:
        return None
    try:
        project_root = Path(report.project_path).resolve()
        loc_path = Path(pkg_location).resolve()
        rel = loc_path.relative_to(project_root)
        return rel.as_posix()
    except (ValueError, OSError):
        return None


def report_to_sarif(report: ScanReport) -> dict[str, Any]:
    """Convert a PipSutra ScanReport into a SARIF v2.1.0 document."""
    rules: list[dict[str, Any]] = []
    seen_rules: set[str] = set()

    for sf in report.static_findings:
        if sf.rule_id not in seen_rules:
            seen_rules.add(sf.rule_id)
            meta = STATIC_RULES.get(sf.rule_id, {})
            rules.append(
                {
                    "id": sf.rule_id,
                    "name": sf.title,
                    "shortDescription": {"text": meta.get("title", sf.title)},
                    "fullDescription": {"text": meta.get("description", sf.message)},
                    "defaultConfiguration": {"level": _sarif_level(sf.severity)},
                    "help": {"text": sf.recommendation},
                    "properties": {"tags": ["security", "static-analysis"]},
                }
            )

    for vf in report.vulnerabilities:
        if vf.vulnerability_id not in seen_rules:
            seen_rules.add(vf.vulnerability_id)
            rules.append(
                {
                    "id": vf.vulnerability_id,
                    "name": f"Dependency vulnerability {vf.vulnerability_id}",
                    "shortDescription": {
                        "text": vf.summary or f"Vulnerability {vf.vulnerability_id}"
                    },
                    "fullDescription": {
                        "text": vf.details or vf.summary or vf.vulnerability_id
                    },
                    "defaultConfiguration": {"level": _sarif_level(vf.severity)},
                    "properties": {"tags": ["security", "dependency", "osv"]},
                }
            )

    pkg_locations = {
        pkg.normalized_name: _relative_lockfile_uri(report, pkg.location)
        for pkg in report.inventory.packages
        if pkg.resolution_source == "lockfile"
    }

    results: list[dict[str, Any]] = []

    for sf in report.static_findings:
        region: dict[str, Any] = {"startLine": max(1, sf.line)}
        if sf.column is not None and sf.column >= 1:
            region["startColumn"] = sf.column
        results.append(
            {
                "ruleId": sf.rule_id,
                "level": _sarif_level(sf.severity),
                "message": {
                    "text": (
                        f"{sf.title}: {sf.message} "
                        f"(severity={sf.severity}, confidence={sf.confidence})"
                    )
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": sf.file,
                                "uriBaseId": "%SRCROOT%",
                            },
                            "region": region,
                        }
                    }
                ],
                "properties": {
                    "severity": sf.severity,
                    "confidence": sf.confidence,
                    "evidence": sf.evidence,
                    "recommendation": sf.recommendation,
                },
            }
        )

    for vf in report.vulnerabilities:
        norm_pkg = vf.package.lower().replace("_", "-")
        extra_ids = [i for i in [*vf.cve_ids, *vf.ghsa_ids] if i != vf.vulnerability_id]
        parts = [f"{vf.package}=={vf.version}: {vf.vulnerability_id}"]
        if extra_ids:
            parts.append(f"aliases={','.join(extra_ids)}")
        if vf.affected_ranges:
            parts.append(f"affected={'; '.join(vf.affected_ranges)}")
        if vf.fixed_versions:
            parts.append(f"fixed_in={','.join(vf.fixed_versions)}")
        if vf.summary:
            parts.append(vf.summary)

        entry: dict[str, Any] = {
            "ruleId": vf.vulnerability_id,
            "level": _sarif_level(vf.severity),
            "message": {"text": " | ".join(parts)},
            "logicalLocations": [
                {
                    "name": f"{vf.package}=={vf.version}",
                    "kind": "package",
                }
            ],
            "properties": {
                "package": vf.package,
                "version": vf.version,
                "severity": vf.severity,
                "cve_ids": vf.cve_ids,
                "ghsa_ids": vf.ghsa_ids,
                "affected_ranges": vf.affected_ranges,
                "fixed_versions": vf.fixed_versions,
                "from_cache": vf.from_cache,
            },
        }
        loc_uri = pkg_locations.get(norm_pkg)
        if loc_uri:
            entry["locations"] = [
                {
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": loc_uri,
                            "uriBaseId": "%SRCROOT%",
                        },
                        "region": {"startLine": 1},
                    }
                }
            ]
        results.append(entry)

    notifications = [
        {"level": "warning", "message": {"text": err}} for err in report.errors
    ]

    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": report.tool,
                        "version": report.tool_version,
                        "informationUri": "https://github.com/nikhil-mutreja/pipsutra",
                        "rules": rules,
                    }
                },
                "results": results,
                "invocations": [
                    {
                        "executionSuccessful": len(report.errors) == 0,
                        "toolExecutionNotifications": notifications,
                    }
                ],
            }
        ],
    }


def report_to_sarif_json(report: ScanReport, *, indent: int = 2) -> str:
    return json.dumps(report_to_sarif(report), indent=indent)
