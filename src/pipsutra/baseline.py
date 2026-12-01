from __future__ import annotations

import json
from datetime import date
from pathlib import Path

from pipsutra.models import (
    BaselineDiff,
    ScanReport,
    StaticFinding,
    SuppressionRecord,
    VulnerabilityFinding,
)
from pipsutra.risk import calculate_risk


def _vuln_key(finding: VulnerabilityFinding) -> tuple[str, str, str]:
    return (
        finding.package.lower().replace("_", "-"),
        finding.version,
        finding.vulnerability_id,
    )


def _static_key(finding: StaticFinding) -> tuple[str, str, int, str]:
    return (
        finding.rule_id,
        finding.file,
        finding.line,
        finding.evidence,
    )


def apply_baseline(report: ScanReport, baseline_path: Path) -> ScanReport:
    """Compare current findings against a baseline ScanReport JSON file.

    Returns a new ScanReport containing only newly introduced findings, with
    `baseline_diff` populated for deterministic CI gating.
    """
    if not baseline_path.is_file():
        raise ValueError(f"Baseline file does not exist: {baseline_path}")
    try:
        raw = json.loads(baseline_path.read_text(encoding="utf-8"))
        baseline = ScanReport.model_validate(raw)
    except Exception as exc:
        raise ValueError(f"Invalid baseline report {baseline_path}: {exc}") from exc

    base_vulns = {_vuln_key(v) for v in baseline.vulnerabilities}
    base_static = {_static_key(s) for s in baseline.static_findings}

    curr_vuln_keys = {_vuln_key(v) for v in report.vulnerabilities}
    curr_static_keys = {_static_key(s) for s in report.static_findings}

    new_vulns = [v for v in report.vulnerabilities if _vuln_key(v) not in base_vulns]
    new_static = [
        s for s in report.static_findings if _static_key(s) not in base_static
    ]

    unchanged = len(curr_vuln_keys & base_vulns) + len(curr_static_keys & base_static)
    resolved_vulns = len(base_vulns - curr_vuln_keys)
    resolved_static = len(base_static - curr_static_keys)

    diff = BaselineDiff(
        baseline_path=str(baseline_path),
        new_vulnerabilities=len(new_vulns),
        resolved_vulnerabilities=resolved_vulns,
        new_static_findings=len(new_static),
        resolved_static_findings=resolved_static,
        unchanged_findings=unchanged,
    )

    new_risk = calculate_risk(new_vulns, new_static)
    if report.risk.level == "UNKNOWN":
        new_risk = new_risk.model_copy(
            update={
                "level": "UNKNOWN",
                "explanation": report.risk.explanation,
            }
        )

    return report.model_copy(
        update={
            "vulnerabilities": new_vulns,
            "static_findings": new_static,
            "risk": new_risk,
            "baseline_diff": diff,
        }
    )


def _matches_vuln_suppression(vf: VulnerabilityFinding, sup: SuppressionRecord) -> bool:
    ids = {vf.vulnerability_id, *vf.aliases, *vf.cve_ids, *vf.ghsa_ids}
    if sup.finding_id not in ids:
        return False
    if sup.target:
        return vf.package.lower().replace("_", "-") == sup.target.lower().replace(
            "_", "-"
        )
    return True


def _matches_static_suppression(sf: StaticFinding, sup: SuppressionRecord) -> bool:
    if sup.finding_id != sf.rule_id:
        return False
    if sup.target:
        return sf.file == sup.target
    return True


def apply_suppressions(
    report: ScanReport,
    suppressions: list[SuppressionRecord],
    *,
    today: date | None = None,
) -> ScanReport:
    """Apply configured finding suppressions, flagging any expired exceptions."""
    if not suppressions:
        return report

    current_date = today or date.today()
    active: list[SuppressionRecord] = []
    expired_records: list[SuppressionRecord] = []

    for sup in suppressions:
        if sup.expires:
            try:
                exp_date = date.fromisoformat(sup.expires)
                if exp_date < current_date:
                    expired_records.append(sup.model_copy(update={"expired": True}))
                    continue
            except ValueError:
                # Malformed date: treat as expired so it is surfaced as a warning.
                expired_records.append(sup.model_copy(update={"expired": True}))
                continue
        active.append(sup)

    kept_vulns: list[VulnerabilityFinding] = []
    suppressed_count = 0
    for vf in report.vulnerabilities:
        if any(_matches_vuln_suppression(vf, sup) for sup in active):
            suppressed_count += 1
        else:
            kept_vulns.append(vf)

    kept_static: list[StaticFinding] = []
    for sf in report.static_findings:
        if any(_matches_static_suppression(sf, sup) for sup in active):
            suppressed_count += 1
        else:
            kept_static.append(sf)

    new_errors = list(report.errors)
    for exp in expired_records:
        new_errors.append(
            f"Expired suppression for {exp.finding_id} "
            f"(expired {exp.expires}): {exp.reason}"
        )

    new_risk = calculate_risk(kept_vulns, kept_static)
    if report.risk.level == "UNKNOWN":
        new_risk = new_risk.model_copy(
            update={"level": "UNKNOWN", "explanation": report.risk.explanation}
        )

    return report.model_copy(
        update={
            "vulnerabilities": kept_vulns,
            "static_findings": kept_static,
            "risk": new_risk,
            "suppressed_count": suppressed_count,
            "expired_suppressions": expired_records,
            "errors": new_errors,
        }
    )
