from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from pipsutra.models import ScanReport, StaticFinding, VulnerabilityFinding


@dataclass
class ReportDiff:
    added_packages: list[tuple[str, str]] = field(default_factory=list)
    removed_packages: list[tuple[str, str]] = field(default_factory=list)
    updated_packages: list[tuple[str, str, str]] = field(default_factory=list)
    new_vulnerabilities: list[VulnerabilityFinding] = field(default_factory=list)
    resolved_vulnerabilities: list[VulnerabilityFinding] = field(default_factory=list)
    new_static_findings: list[StaticFinding] = field(default_factory=list)
    resolved_static_findings: list[StaticFinding] = field(default_factory=list)
    added_edges: list[tuple[str, str]] = field(default_factory=list)
    removed_edges: list[tuple[str, str]] = field(default_factory=list)
    risk_score_delta: int = 0
    base_risk_level: str = "UNKNOWN"
    head_risk_level: str = "UNKNOWN"

    def to_dict(self) -> dict[str, object]:
        return {
            "added_packages": [
                {"package": n, "version": v} for n, v in self.added_packages
            ],
            "removed_packages": [
                {"package": n, "version": v} for n, v in self.removed_packages
            ],
            "updated_packages": [
                {"package": n, "from_version": old, "to_version": new}
                for n, old, new in self.updated_packages
            ],
            "new_vulnerabilities": [
                v.model_dump(mode="json") for v in self.new_vulnerabilities
            ],
            "resolved_vulnerabilities": [
                v.model_dump(mode="json") for v in self.resolved_vulnerabilities
            ],
            "new_static_findings": [
                s.model_dump(mode="json") for s in self.new_static_findings
            ],
            "resolved_static_findings": [
                s.model_dump(mode="json") for s in self.resolved_static_findings
            ],
            "added_edges": [{"parent": p, "child": c} for p, c in self.added_edges],
            "removed_edges": [{"parent": p, "child": c} for p, c in self.removed_edges],
            "risk_score_delta": self.risk_score_delta,
            "base_risk_level": self.base_risk_level,
            "head_risk_level": self.head_risk_level,
        }


def load_scan_report(path: Path) -> ScanReport:
    if not path.is_file():
        raise ValueError(f"Report file does not exist: {path}")
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        return ScanReport.model_validate(raw)
    except Exception as exc:
        raise ValueError(f"Invalid ScanReport JSON {path}: {exc}") from exc


def diff_scan_reports(base: ScanReport, head: ScanReport) -> ReportDiff:
    """Compare two ScanReports (e.g. main vs feature branch) for PR review."""
    base_pkgs = {p.normalized_name: p.version for p in base.inventory.packages}
    head_pkgs = {p.normalized_name: p.version for p in head.inventory.packages}

    added = sorted(
        (name, head_pkgs[name]) for name in head_pkgs.keys() - base_pkgs.keys()
    )
    removed = sorted(
        (name, base_pkgs[name]) for name in base_pkgs.keys() - head_pkgs.keys()
    )
    updated = sorted(
        (name, base_pkgs[name], head_pkgs[name])
        for name in base_pkgs.keys() & head_pkgs.keys()
        if base_pkgs[name] != head_pkgs[name]
    )

    def _vkey(v: VulnerabilityFinding) -> tuple[str, str, str]:
        return (v.package.lower().replace("_", "-"), v.version, v.vulnerability_id)

    def _skey(s: StaticFinding) -> tuple[str, str, int, str]:
        return (s.rule_id, s.file, s.line, s.evidence)

    base_v_map = {_vkey(v): v for v in base.vulnerabilities}
    head_v_map = {_vkey(v): v for v in head.vulnerabilities}
    new_vulns = [head_v_map[k] for k in sorted(head_v_map.keys() - base_v_map.keys())]
    resolved_vulns = [
        base_v_map[k] for k in sorted(base_v_map.keys() - head_v_map.keys())
    ]

    base_s_map = {_skey(s): s for s in base.static_findings}
    head_s_map = {_skey(s): s for s in head.static_findings}
    new_static = [head_s_map[k] for k in sorted(head_s_map.keys() - base_s_map.keys())]
    resolved_static = [
        base_s_map[k] for k in sorted(base_s_map.keys() - head_s_map.keys())
    ]

    base_edges = {(e.parent, e.child) for e in base.inventory.edges}
    head_edges = {(e.parent, e.child) for e in head.inventory.edges}

    return ReportDiff(
        added_packages=added,
        removed_packages=removed,
        updated_packages=updated,
        new_vulnerabilities=new_vulns,
        resolved_vulnerabilities=resolved_vulns,
        new_static_findings=new_static,
        resolved_static_findings=resolved_static,
        added_edges=sorted(head_edges - base_edges),
        removed_edges=sorted(base_edges - head_edges),
        risk_score_delta=head.risk.score - base.risk.score,
        base_risk_level=base.risk.level,
        head_risk_level=head.risk.level,
    )
