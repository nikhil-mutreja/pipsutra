from __future__ import annotations

import json
from datetime import date
from pathlib import Path

from typer.testing import CliRunner

from pipsutra.baseline import apply_suppressions
from pipsutra.cli import app
from pipsutra.config import PolicyConfig, evaluate_policy
from pipsutra.diff import diff_scan_reports
from pipsutra.health import inspect_package_health
from pipsutra.history import load_scan_history, save_scan_snapshot
from pipsutra.licenses import inspect_licenses
from pipsutra.models import (
    Dependency,
    DependencyEdge,
    Inventory,
    Package,
    RiskSummary,
    ScanReport,
    StaticFinding,
    SuppressionRecord,
    VulnerabilityFinding,
)
from pipsutra.reachability import annotate_reachability
from pipsutra.remediation import build_remediation_suggestions
from pipsutra.sbom import inventory_to_cyclonedx, inventory_to_spdx

runner = CliRunner()


def test_reachability_and_remediation(tmp_path: Path) -> None:
    project = tmp_path / "proj"
    env = tmp_path / "env"
    project.mkdir()
    env.mkdir()
    (project / "app.py").write_text("import requests\n", encoding="utf-8")

    inv = Inventory(
        project_path=str(project),
        environment_path=str(env),
        declared_dependencies=[
            Dependency(
                name="requests",
                normalized_name="requests",
                specifier=">=2.28",
                source="requirements.txt:1",
            ),
            Dependency(
                name="unused-direct",
                normalized_name="unused-direct",
                specifier=">=1.0",
                source="requirements.txt:2",
            ),
        ],
        packages=[
            Package(
                name="requests",
                normalized_name="requests",
                version="2.28.0",
                direct=True,
                dependency_depth=0,
            ),
            Package(
                name="unused-direct",
                normalized_name="unused-direct",
                version="1.0.0",
                direct=True,
                dependency_depth=0,
            ),
            Package(
                name="urllib3",
                normalized_name="urllib3",
                version="1.26.0",
                direct=False,
                dependency_depth=1,
            ),
        ],
    )
    vulns = [
        VulnerabilityFinding(
            package="requests",
            version="2.28.0",
            vulnerability_id="CVE-2023-32681",
            fixed_versions=["2.31.0"],
            severity="MEDIUM",
        ),
        VulnerabilityFinding(
            package="unused-direct",
            version="1.0.0",
            vulnerability_id="CVE-2026-0002",
            fixed_versions=["2.0.0"],
            severity="HIGH",
        ),
        VulnerabilityFinding(
            package="urllib3",
            version="1.26.0",
            vulnerability_id="CVE-2026-0003",
            severity="HIGH",
        ),
    ]
    annotated = annotate_reachability(vulns, inv)
    with_rem = build_remediation_suggestions(annotated, inv)

    assert with_rem[0].reachability_status == "usage_detected"
    assert any("app.py:1" in loc for loc in with_rem[0].usage_locations)
    assert with_rem[0].remediation is not None
    assert with_rem[0].remediation.suggested_version == "2.31.0"
    assert with_rem[0].remediation.is_major_upgrade is False
    assert with_rem[0].remediation.manifest_sources == ["requirements.txt:1"]

    assert with_rem[1].reachability_status == "no_usage_detected"
    assert with_rem[1].remediation is not None
    assert with_rem[1].remediation.is_major_upgrade is True

    assert with_rem[2].reachability_status == "unknown"


def test_licenses_and_policy_evaluation(tmp_path: Path) -> None:
    project = tmp_path / "proj"
    env = tmp_path / ".venv"
    sp = env / "lib" / "python3.12" / "site-packages"
    project.mkdir()
    sp.mkdir(parents=True)

    d1 = sp / "mit_pkg-1.0.dist-info"
    d1.mkdir()
    (d1 / "METADATA").write_text(
        "Metadata-Version: 2.4\nName: mit-pkg\nVersion: 1.0\n"
        "License-Expression: MIT\n\n",
        encoding="utf-8",
    )
    d2 = sp / "gpl_pkg-1.0.dist-info"
    d2.mkdir()
    (d2 / "METADATA").write_text(
        "Metadata-Version: 2.1\nName: gpl-pkg\nVersion: 1.0\nLicense: GPL-3.0\n\n",
        encoding="utf-8",
    )
    d3 = sp / "nolicense_pkg-1.0.dist-info"
    d3.mkdir()
    (d3 / "METADATA").write_text(
        "Metadata-Version: 2.1\nName: nolicense-pkg\nVersion: 1.0\n\n",
        encoding="utf-8",
    )

    inv = Inventory(
        project_path=str(project),
        environment_path=str(env),
        packages=[
            Package(name="mit-pkg", normalized_name="mit-pkg", version="1.0"),
            Package(name="gpl-pkg", normalized_name="gpl-pkg", version="1.0"),
            Package(
                name="nolicense-pkg", normalized_name="nolicense-pkg", version="1.0"
            ),
        ],
    )
    lics = inspect_licenses(inv, denylist=["GPL-3.0"])
    by_name = {item.normalized_name: item for item in lics}
    assert by_name["mit-pkg"].status == "allowed"
    assert by_name["mit-pkg"].confidence == "HIGH"
    assert by_name["gpl-pkg"].status == "denied"
    assert by_name["nolicense-pkg"].status == "unknown"

    report = ScanReport(
        tool_version="0.2.0",
        project_path=str(project),
        environment_path=str(env),
        inventory=inv,
        risk=RiskSummary(score=0, level="LOW", explanation="test"),
        licenses=lics,
    )
    policy = PolicyConfig(allow_unknown_licenses=False, require_lockfile=True)
    violations = evaluate_policy(report, policy)
    assert {v.policy for v in violations} == {
        "require_lockfile",
        "license_policy",
        "allow_unknown_licenses",
    }


def test_sbom_cyclonedx_and_spdx(tmp_path: Path) -> None:
    inv = Inventory(
        project_path=str(tmp_path),
        environment_path=str(tmp_path),
        packages=[
            Package(
                name="requests",
                normalized_name="requests",
                version="2.32.0",
                direct=True,
                dependency_depth=0,
            ),
            Package(
                name="urllib3",
                normalized_name="urllib3",
                version="2.2.1",
                direct=False,
                dependency_depth=1,
            ),
        ],
        edges=[DependencyEdge(parent="requests", child="urllib3")],
    )
    cdx = inventory_to_cyclonedx(inv, tool_version="0.2.0")
    assert cdx["bomFormat"] == "CycloneDX"
    assert cdx["specVersion"] == "1.5"
    assert len(cdx["components"]) == 2

    spdx = inventory_to_spdx(inv, tool_version="0.2.0")
    assert spdx["spdxVersion"] == "SPDX-2.3"
    assert len(spdx["packages"]) == 3  # root + 2 deps


def test_package_health_signals(monkeypatch, tmp_path: Path) -> None:
    def fake_fetch(name: str, *, timeout: float) -> dict[str, object]:
        return {
            "info": {
                "version": "2.0.0",
                "classifiers": ["Development Status :: 7 - Inactive"],
            },
            "releases": {
                "1.0.0": [
                    {"yanked": True, "upload_time_iso_8601": "2020-01-01T00:00:00Z"}
                ],
                "2.0.0": [
                    {"yanked": False, "upload_time_iso_8601": "2020-01-01T00:00:00Z"}
                ],
            },
        }

    monkeypatch.setattr("pipsutra.health._fetch_pypi_metadata", fake_fetch)
    inv = Inventory(
        project_path=str(tmp_path),
        environment_path=str(tmp_path),
        packages=[Package(name="old-pkg", normalized_name="old-pkg", version="1.0.0")],
    )
    records, warnings = inspect_package_health(inv, cache_dir=tmp_path / "cache")
    assert warnings == []
    assert len(records) == 1
    assert records[0].yanked is True
    assert records[0].deprecated_or_inactive is True
    assert records[0].metadata_incomplete is True


def test_suppressions_active_and_expired() -> None:
    report = ScanReport(
        tool_version="0.2.0",
        project_path=".",
        environment_path=".venv",
        inventory=Inventory(project_path=".", environment_path=".venv"),
        static_findings=[
            StaticFinding(
                rule_id="DG-PY-001",
                title="Dynamic execution",
                severity="HIGH",
                confidence="HIGH",
                message="eval",
                file="a.py",
                line=1,
                evidence="eval(x)",
                recommendation="Avoid eval",
            ),
            StaticFinding(
                rule_id="DG-PY-008",
                title="Weak hash",
                severity="MEDIUM",
                confidence="MEDIUM",
                message="md5",
                file="b.py",
                line=2,
                evidence="hashlib.md5(x)",
                recommendation="Use sha256",
            ),
        ],
        risk=RiskSummary(score=40, level="MEDIUM", explanation="test"),
    )
    suppressions = [
        SuppressionRecord(
            finding_id="DG-PY-001",
            reason="Accepted for internal DSL",
            expires="2099-01-01",
        ),
        SuppressionRecord(
            finding_id="DG-PY-008",
            reason="Legacy migration",
            expires="2020-01-01",
        ),
    ]
    filtered = apply_suppressions(report, suppressions, today=date(2026, 12, 1))
    assert filtered.suppressed_count == 1
    assert [f.rule_id for f in filtered.static_findings] == ["DG-PY-008"]
    assert len(filtered.expired_suppressions) == 1
    assert any("Expired suppression" in err for err in filtered.errors)


def test_diff_and_history_and_cli_commands(tmp_path: Path) -> None:
    base = ScanReport(
        tool_version="0.2.0",
        project_path=str(tmp_path),
        environment_path=str(tmp_path),
        inventory=Inventory(
            project_path=str(tmp_path),
            environment_path=str(tmp_path),
            packages=[Package(name="a", normalized_name="a", version="1.0.0")],
        ),
        risk=RiskSummary(score=0, level="LOW", explanation="clean"),
        checks={
            "inventory": "completed",
            "osv": "completed",
            "static_analysis": "completed",
        },
    )
    head = ScanReport(
        tool_version="0.2.0",
        project_path=str(tmp_path),
        environment_path=str(tmp_path),
        inventory=Inventory(
            project_path=str(tmp_path),
            environment_path=str(tmp_path),
            packages=[
                Package(name="a", normalized_name="a", version="2.0.0"),
                Package(name="b", normalized_name="b", version="1.0.0"),
            ],
            edges=[DependencyEdge(parent="a", child="b")],
        ),
        vulnerabilities=[
            VulnerabilityFinding(
                package="b",
                version="1.0.0",
                vulnerability_id="CVE-2026-9999",
                severity="HIGH",
            )
        ],
        risk=RiskSummary(score=25, level="MEDIUM", explanation="1 vuln"),
        checks={
            "inventory": "completed",
            "osv": "completed",
            "static_analysis": "completed",
        },
    )
    diff = diff_scan_reports(base, head)
    assert diff.added_packages == [("b", "1.0.0")]
    assert diff.updated_packages == [("a", "1.0.0", "2.0.0")]
    assert len(diff.new_vulnerabilities) == 1
    assert diff.risk_score_delta == 25

    hdir = tmp_path / ".pipsutra" / "history"
    save_scan_snapshot(base, history_dir=hdir)
    save_scan_snapshot(head, history_dir=hdir)
    hist = load_scan_history(tmp_path, history_dir=hdir)
    assert len(hist) == 2
    assert hist[1].packages_delta == 1
    assert hist[1].vulns_added == 1

    base_file = tmp_path / "base.json"
    head_file = tmp_path / "head.json"
    base_file.write_text(base.model_dump_json(), encoding="utf-8")
    head_file.write_text(head.model_dump_json(), encoding="utf-8")

    res_diff = runner.invoke(
        app, ["diff", str(base_file), str(head_file), "--format", "json"]
    )
    assert res_diff.exit_code == 0
    assert json.loads(res_diff.output)["risk_score_delta"] == 25

    res_hist = runner.invoke(
        app, ["history", "--project", str(tmp_path), "--format", "json"]
    )
    assert res_hist.exit_code == 0
    assert len(json.loads(res_hist.output)) == 2
