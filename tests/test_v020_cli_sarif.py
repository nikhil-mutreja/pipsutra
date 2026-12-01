from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from pipsutra.baseline import apply_baseline
from pipsutra.cli import app
from pipsutra.models import (
    Inventory,
    RiskSummary,
    ScanReport,
    StaticFinding,
    VulnerabilityFinding,
)
from pipsutra.sarif import SARIF_VERSION, report_to_sarif

runner = CliRunner()


def _sample_report() -> ScanReport:
    return ScanReport(
        tool_version="0.2.0",
        project_path="/tmp/proj",
        environment_path="/tmp/env",
        inventory=Inventory(project_path="/tmp/proj", environment_path="/tmp/env"),
        vulnerabilities=[
            VulnerabilityFinding(
                package="requests",
                version="2.28.0",
                vulnerability_id="GHSA-j8r2-6x86-q33q",
                cve_ids=["CVE-2023-32681"],
                affected_ranges=[">=2.3.0, <2.31.0"],
                fixed_versions=["2.31.0"],
                summary="Unintended leak of Proxy-Authorization header",
                severity="MEDIUM",
            )
        ],
        static_findings=[
            StaticFinding(
                rule_id="DG-PY-001",
                title="Dynamic code execution",
                severity="HIGH",
                confidence="HIGH",
                message="Use of eval() executes dynamically supplied code.",
                file="src/app.py",
                line=10,
                column=5,
                evidence="eval(x)",
                recommendation="Avoid eval().",
            )
        ],
        risk=RiskSummary(score=40, level="MEDIUM", explanation="test"),
    )


def test_sarif_structure_and_empty_report() -> None:
    sarif = report_to_sarif(_sample_report())
    assert sarif["version"] == SARIF_VERSION
    run = sarif["runs"][0]
    assert len(run["tool"]["driver"]["rules"]) == 2
    assert len(run["results"]) == 2
    static_res, vuln_res = run["results"]
    assert static_res["level"] == "error"
    assert static_res["locations"][0]["physicalLocation"]["region"]["startLine"] == 10
    assert static_res["locations"][0]["physicalLocation"]["region"]["startColumn"] == 5
    assert vuln_res["logicalLocations"][0]["name"] == "requests==2.28.0"

    empty = ScanReport(
        tool_version="0.2.0",
        project_path=".",
        environment_path=".venv",
        inventory=Inventory(project_path=".", environment_path=".venv"),
        risk=RiskSummary(score=0, level="LOW", explanation="none"),
    )
    empty_sarif = report_to_sarif(empty)
    assert empty_sarif["version"] == "2.1.0"
    assert empty_sarif["runs"][0]["results"] == []


def test_baseline_filters_unchanged_findings_deterministically(tmp_path: Path) -> None:
    base = _sample_report()
    baseline_file = tmp_path / "baseline.json"
    baseline_file.write_text(base.model_dump_json(), encoding="utf-8")

    # Same findings in reverse order -> 0 new findings
    curr_same = base.model_copy(
        update={
            "vulnerabilities": list(reversed(base.vulnerabilities)),
            "static_findings": list(reversed(base.static_findings)),
        }
    )
    diff_same = apply_baseline(curr_same, baseline_file)
    assert diff_same.vulnerabilities == []
    assert diff_same.static_findings == []
    assert diff_same.baseline_diff is not None
    assert diff_same.baseline_diff.unchanged_findings == 2

    # Add a new static finding -> only the new one remains
    new_sf = StaticFinding(
        rule_id="DG-PY-007",
        title="Unsafe YAML loading",
        severity="HIGH",
        confidence="HIGH",
        message="yaml.load without SafeLoader",
        file="src/cfg.py",
        line=3,
        evidence="yaml.load(x)",
        recommendation="Use yaml.safe_load",
    )
    curr_new = base.model_copy(
        update={"static_findings": [*base.static_findings, new_sf]}
    )
    diff_new = apply_baseline(curr_new, baseline_file)
    assert [f.rule_id for f in diff_new.static_findings] == ["DG-PY-007"]
    assert diff_new.baseline_diff is not None
    assert diff_new.baseline_diff.new_static_findings == 1


def test_cli_version_flag_and_config_init(tmp_path: Path) -> None:
    res = runner.invoke(app, ["--version"])
    assert res.exit_code == 0
    assert "PipSutra" in res.output

    res_init = runner.invoke(app, ["config", "init", "--project", str(tmp_path)])
    assert res_init.exit_code == 0
    cfg_path = tmp_path / ".pipsutra.toml"
    assert cfg_path.is_file()

    # Without --force, refuses overwrite
    res_dup = runner.invoke(app, ["config", "init", "--project", str(tmp_path)])
    assert res_dup.exit_code == 2

    res_force = runner.invoke(
        app, ["config", "init", "--project", str(tmp_path), "--force"]
    )
    assert res_force.exit_code == 0


def test_cli_scan_sarif_and_json_and_baseline(tmp_path: Path) -> None:
    project = tmp_path / "proj"
    env = tmp_path / "env"
    project.mkdir()
    env.mkdir()
    (project / "requirements.txt").write_text("", encoding="utf-8")
    (project / "app.py").write_text("eval(x)\n", encoding="utf-8")

    sarif_out = tmp_path / "results.sarif"
    res = runner.invoke(
        app,
        [
            "scan",
            "--project",
            str(project),
            "--environment",
            str(env),
            "--no-osv",
            "--format",
            "sarif",
            "--output",
            str(sarif_out),
            "--fail-on",
            "high",
        ],
    )
    assert res.exit_code == 1
    parsed = json.loads(sarif_out.read_text(encoding="utf-8"))
    assert parsed["version"] == "2.1.0"
    assert parsed["runs"][0]["results"][0]["ruleId"] == "DG-PY-001"

    # Save baseline JSON and re-run with --baseline -> should exit 0!
    base_json = tmp_path / "baseline.json"
    res_json = runner.invoke(
        app,
        [
            "scan",
            "--project",
            str(project),
            "--environment",
            str(env),
            "--no-osv",
            "--format",
            "json",
            "--output",
            str(base_json),
        ],
    )
    assert res_json.exit_code == 0

    res_base = runner.invoke(
        app,
        [
            "scan",
            "--project",
            str(project),
            "--environment",
            str(env),
            "--no-osv",
            "--baseline",
            str(base_json),
            "--fail-on",
            "high",
            "--ci",
        ],
    )
    assert res_base.exit_code == 0
