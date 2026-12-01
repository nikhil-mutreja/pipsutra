from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from pipsutra.models import ScanReport


@dataclass
class HistoryEntry:
    file: str
    generated_at: str
    package_count: int
    vulnerability_count: int
    static_finding_count: int
    risk_score: int
    risk_level: str
    checks_complete: bool
    packages_delta: int = 0
    vulns_added: int = 0
    vulns_resolved: int = 0


def default_history_dir(project_path: str | Path) -> Path:
    return Path(project_path).expanduser().resolve() / ".pipsutra" / "history"


def save_scan_snapshot(report: ScanReport, *, history_dir: Path | None = None) -> Path:
    target_dir = history_dir or default_history_dir(report.project_path)
    target_dir.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(UTC).strftime("%Y%m%dT%H%M%S%fZ")
    out_path = target_dir / f"scan-{ts}.json"
    counter = 1
    while out_path.exists():
        out_path = target_dir / f"scan-{ts}-{counter}.json"
        counter += 1
    out_path.write_text(report.model_dump_json(indent=2) + "\n", encoding="utf-8")
    return out_path


def load_scan_history(
    project_path: str | Path, *, history_dir: Path | None = None
) -> list[HistoryEntry]:
    target_dir = history_dir or default_history_dir(project_path)
    if not target_dir.is_dir():
        return []

    reports: list[tuple[Path, ScanReport]] = []
    for path in sorted(target_dir.glob("*.json")):
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
            reports.append((path, ScanReport.model_validate(raw)))
        except Exception:
            continue

    reports.sort(key=lambda item: (item[1].generated_at, item[0].name))
    entries: list[HistoryEntry] = []
    prev_vulns: set[tuple[str, str, str]] | None = None
    prev_pkg_count: int | None = None

    for path, rep in reports:
        curr_vulns = {
            (v.package.lower().replace("_", "-"), v.version, v.vulnerability_id)
            for v in rep.vulnerabilities
        }
        pkg_count = len(rep.inventory.packages)
        checks_complete = all(status == "completed" for status in rep.checks.values())
        if prev_vulns is None or prev_pkg_count is None:
            vulns_added = 0
            vulns_resolved = 0
            pkg_delta = 0
        else:
            vulns_added = len(curr_vulns - prev_vulns)
            vulns_resolved = len(prev_vulns - curr_vulns)
            pkg_delta = pkg_count - prev_pkg_count

        entries.append(
            HistoryEntry(
                file=path.name,
                generated_at=rep.generated_at.isoformat(),
                package_count=pkg_count,
                vulnerability_count=len(rep.vulnerabilities),
                static_finding_count=len(rep.static_findings),
                risk_score=rep.risk.score,
                risk_level=rep.risk.level,
                checks_complete=checks_complete,
                packages_delta=pkg_delta,
                vulns_added=vulns_added,
                vulns_resolved=vulns_resolved,
            )
        )
        prev_vulns = curr_vulns
        prev_pkg_count = pkg_count

    return entries
