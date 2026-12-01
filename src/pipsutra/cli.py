from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path
from typing import Literal

import typer
from rich.console import Console
from rich.table import Table

from pipsutra._version import __version__
from pipsutra.api import build_inventory_report, scan_project
from pipsutra.baseline import apply_baseline, apply_suppressions
from pipsutra.config import (
    DEFAULT_CONFIG_FILENAME,
    evaluate_policy,
    generate_default_config,
    load_config,
)
from pipsutra.diff import diff_scan_reports, load_scan_report
from pipsutra.health import inspect_package_health
from pipsutra.history import load_scan_history, save_scan_snapshot
from pipsutra.licenses import inspect_licenses
from pipsutra.models import ScanReport
from pipsutra.sarif import report_to_sarif_json
from pipsutra.sbom import generate_sbom_json

app = typer.Typer(
    name="pipsutra",
    help="Explainable security analysis for Python dependencies.",
    no_args_is_help=True,
    epilog="Developed by Nikhil Mutreja | Apache-2.0 License",
)
config_app = typer.Typer(help="Manage PipSutra configuration files.")
app.add_typer(config_app, name="config")

console = Console()
_SEVERITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def _version_callback(value: bool) -> None:
    if value:
        console.print(f"PipSutra {__version__}\nDeveloped by Nikhil Mutreja")
        raise typer.Exit()


@app.callback()
def main(
    version_flag: bool = typer.Option(
        False,
        "--version",
        "-V",
        callback=_version_callback,
        is_eager=True,
        help="Show PipSutra version and exit.",
    ),
) -> None:
    """Explainable security analysis for Python dependencies."""


def _has_blocking_findings(report: ScanReport, threshold: str) -> bool:
    if threshold == "none":
        return False
    minimum = _SEVERITY_RANK[threshold.upper()]
    vulnerability_match = any(
        _SEVERITY_RANK.get(finding.severity, 0) >= minimum
        for finding in report.vulnerabilities
    )
    static_match = any(
        _SEVERITY_RANK.get(finding.severity, 0) >= minimum
        for finding in report.static_findings
    )
    return vulnerability_match or static_match


@app.command()
def version() -> None:
    """Print the installed PipSutra version."""
    console.print(f"PipSutra {__version__}\nDeveloped by Nikhil Mutreja")


@config_app.command("init")
def config_init(
    project: Path = typer.Option(
        Path("."), "--project", "-p", exists=True, file_okay=False
    ),
    force: bool = typer.Option(
        False, "--force", "-f", help="Overwrite an existing .pipsutra.toml file."
    ),
) -> None:
    """Create a default .pipsutra.toml configuration file."""
    target = project / DEFAULT_CONFIG_FILENAME
    if target.exists() and not force:
        console.print(
            f"[yellow]{target} already exists.[/yellow] Use --force to overwrite."
        )
        raise typer.Exit(code=2)
    target.write_text(generate_default_config(), encoding="utf-8")
    console.print(f"[green]Configuration written to {target}[/green]")


def _write_output(payload: str, output: Path | None, label: str) -> None:
    if output is None:
        typer.echo(payload)
        return
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(payload + "\n", encoding="utf-8")
    console.print(f"[green]{label} report written to {output}[/green]")


@app.command()
def inventory(
    project: Path = typer.Option(
        Path("."), "--project", "-p", exists=True, file_okay=False
    ),
    environment: Path | None = typer.Option(
        None, "--environment", "-e", exists=True, file_okay=False
    ),
    output: Path | None = typer.Option(None, "--output", "-o"),
) -> None:
    """Discover declared and installed dependencies and export an inventory."""
    try:
        report = build_inventory_report(project, environment)
    except (ValueError, OSError) as exc:
        console.print(f"[red]Inventory failed:[/red] {exc}")
        raise typer.Exit(code=2) from exc

    table = Table(title="PipSutra dependency inventory")
    for heading in ("Package", "Version", "Classification", "Source", "Depth"):
        table.add_column(heading)
    for package in report.packages:
        if package.direct:
            classification = "direct"
        elif package.dependency_depth is not None:
            classification = "transitive"
        else:
            classification = "unlinked"
        depth = (
            str(package.dependency_depth)
            if package.dependency_depth is not None
            else "—"
        )
        table.add_row(
            package.name,
            package.version,
            classification,
            package.resolution_source,
            depth,
        )
    console.print(table)
    console.print(
        f"Declared: {len(report.declared_dependencies)} | "
        f"Resolved/Installed: {len(report.packages)} | Edges: {len(report.edges)} | "
        f"Missing direct: {len(report.missing_declared)}"
    )
    if report.lockfiles_used:
        console.print(f"Lockfiles: {', '.join(report.lockfiles_used)}")
    for warning in report.warnings:
        console.print(f"[yellow]Warning:[/yellow] {warning}")
    if output:
        _write_output(report.model_dump_json(indent=2), output, "JSON")


@app.command()
def sbom(
    project: Path = typer.Option(
        Path("."), "--project", "-p", exists=True, file_okay=False
    ),
    environment: Path | None = typer.Option(
        None, "--environment", "-e", exists=True, file_okay=False
    ),
    sbom_format: Literal["cyclonedx", "spdx"] = typer.Option(
        "cyclonedx", "--format", "-f", help="SBOM format: cyclonedx or spdx."
    ),
    output: Path | None = typer.Option(None, "--output", "-o"),
) -> None:
    """Generate a CycloneDX or SPDX Software Bill of Materials."""
    try:
        inv = build_inventory_report(project, environment)
        lics = inspect_licenses(inv)
        payload = generate_sbom_json(
            inv, fmt=sbom_format, tool_version=__version__, licenses=lics
        )
    except (ValueError, OSError) as exc:
        console.print(f"[red]SBOM generation failed:[/red] {exc}")
        raise typer.Exit(code=2) from exc
    _write_output(payload, output, sbom_format.upper())


@app.command()
def licenses(
    project: Path = typer.Option(
        Path("."), "--project", "-p", exists=True, file_okay=False
    ),
    environment: Path | None = typer.Option(
        None, "--environment", "-e", exists=True, file_okay=False
    ),
    output_format: Literal["text", "json"] = typer.Option(
        "text", "--format", "-f", help="Output format: text or json."
    ),
    output: Path | None = typer.Option(None, "--output", "-o"),
) -> None:
    """Inspect dependency licenses and evaluate configured license policies."""
    try:
        cfg = load_config(project)
        inv = build_inventory_report(project, environment)
        items = inspect_licenses(
            inv,
            allowlist=cfg.policy.license_allowlist,
            denylist=cfg.policy.license_denylist,
        )
    except (ValueError, OSError) as exc:
        console.print(f"[red]License inspection failed:[/red] {exc}")
        raise typer.Exit(code=2) from exc

    if output_format == "json":
        payload = json.dumps([item.model_dump(mode="json") for item in items], indent=2)
        _write_output(payload, output, "JSON")
        return

    table = Table(title="PipSutra license inventory")
    for heading in ("Package", "Version", "License", "Source", "Confidence", "Status"):
        table.add_column(heading)
    for item in items:
        table.add_row(
            item.package,
            item.version,
            item.license,
            item.source,
            item.confidence,
            item.status,
        )
    console.print(table)
    if output:
        payload = json.dumps([item.model_dump(mode="json") for item in items], indent=2)
        _write_output(payload, output, "JSON")


@app.command()
def health(
    project: Path = typer.Option(
        Path("."), "--project", "-p", exists=True, file_okay=False
    ),
    environment: Path | None = typer.Option(
        None, "--environment", "-e", exists=True, file_okay=False
    ),
    offline: bool = typer.Option(
        False, "--offline", help="Use cached PyPI metadata without network calls."
    ),
    timeout: float = typer.Option(10.0, "--timeout", min=1.0, max=60.0),
    output_format: Literal["text", "json"] = typer.Option(
        "text", "--format", "-f", help="Output format: text or json."
    ),
    output: Path | None = typer.Option(None, "--output", "-o"),
) -> None:
    """Inspect package maintenance and health risk indicators."""
    try:
        inv = build_inventory_report(project, environment)
        records, warnings = inspect_package_health(
            inv, offline=offline, timeout=timeout
        )
    except (ValueError, OSError) as exc:
        console.print(f"[red]Health check failed:[/red] {exc}")
        raise typer.Exit(code=2) from exc

    if output_format == "json":
        payload = json.dumps([rec.model_dump(mode="json") for rec in records], indent=2)
        _write_output(payload, output, "JSON")
        return

    table = Table(title="PipSutra package health signals (risk indicators only)")
    for heading in ("Package", "Version", "Latest", "Age (d)", "Source", "Signals"):
        table.add_column(heading)
    for rec in records:
        age = (
            str(rec.latest_release_age_days)
            if rec.latest_release_age_days is not None
            else "—"
        )
        table.add_row(
            rec.package,
            rec.version,
            rec.latest_version or "—",
            age,
            rec.source,
            "; ".join(rec.signals) if rec.signals else "—",
        )
    console.print(table)
    for warning in warnings:
        console.print(f"[yellow]Warning:[/yellow] {warning}")
    if output:
        payload = json.dumps([rec.model_dump(mode="json") for rec in records], indent=2)
        _write_output(payload, output, "JSON")


@app.command()
def diff(
    base_report: Path,
    head_report: Path,
    output_format: Literal["text", "json"] = typer.Option(
        "text", "--format", "-f", help="Output format: text or json."
    ),
) -> None:
    """Compare two ScanReports for pull-request dependency change review."""
    try:
        base = load_scan_report(base_report)
        head = load_scan_report(head_report)
        result = diff_scan_reports(base, head)
    except (ValueError, OSError) as exc:
        console.print(f"[red]Diff failed:[/red] {exc}")
        raise typer.Exit(code=2) from exc

    if output_format == "json":
        typer.echo(json.dumps(result.to_dict(), indent=2))
        return

    console.print(
        f"[bold]Dependency diff:[/bold] +{len(result.added_packages)} added, "
        f"-{len(result.removed_packages)} removed, "
        f"~{len(result.updated_packages)} updated"
    )
    console.print(
        f"Vulnerabilities: +{len(result.new_vulnerabilities)} new, "
        f"-{len(result.resolved_vulnerabilities)} resolved"
    )
    console.print(
        f"Static findings: +{len(result.new_static_findings)} new, "
        f"-{len(result.resolved_static_findings)} resolved"
    )
    console.print(
        f"Risk delta: {result.risk_score_delta:+d} "
        f"({result.base_risk_level} -> {result.head_risk_level})"
    )


@app.command()
def history(
    project: Path = typer.Option(
        Path("."), "--project", "-p", exists=True, file_okay=False
    ),
    output_format: Literal["text", "json"] = typer.Option(
        "text", "--format", "-f", help="Output format: text or json."
    ),
) -> None:
    """Show local scan history and trends for a project."""
    entries = load_scan_history(project)
    if output_format == "json":
        typer.echo(json.dumps([asdict(e) for e in entries], indent=2))
        return
    if not entries:
        console.print("No scan history found. Run `pipsutra scan --save-history`.")
        return

    table = Table(title="PipSutra scan history")
    for heading in (
        "Timestamp",
        "Packages",
        "Vulns",
        "Static",
        "Risk",
        "Complete",
        "Delta (P / +V / -V)",
    ):
        table.add_column(heading)
    for entry in entries:
        table.add_row(
            entry.generated_at[:19],
            str(entry.package_count),
            str(entry.vulnerability_count),
            str(entry.static_finding_count),
            f"{entry.risk_level} ({entry.risk_score})",
            "yes" if entry.checks_complete else "partial",
            f"{entry.packages_delta:+d} / +{entry.vulns_added} / "
            f"-{entry.vulns_resolved}",
        )
    console.print(table)


@app.command()
def scan(
    project: Path = typer.Option(
        Path("."), "--project", "-p", exists=True, file_okay=False
    ),
    environment: Path | None = typer.Option(
        None, "--environment", "-e", exists=True, file_okay=False
    ),
    output: Path | None = typer.Option(None, "--output", "-o"),
    output_format: Literal["text", "json", "sarif"] | None = typer.Option(
        None,
        "--format",
        "-f",
        help="Output format: text, json, or sarif.",
    ),
    no_osv: bool = typer.Option(
        False, "--no-osv", help="Skip OSV vulnerability checks."
    ),
    offline: bool = typer.Option(
        False,
        "--offline",
        help="Use cached OSV vulnerability data without network requests.",
    ),
    no_static: bool = typer.Option(
        False, "--no-static", help="Skip Python AST checks."
    ),
    timeout: float | None = typer.Option(
        None, "--timeout", min=1.0, max=120.0, help="OSV request timeout in seconds."
    ),
    fail_on: Literal["none", "low", "medium", "high", "critical"] | None = typer.Option(
        None,
        "--fail-on",
        help="Exit with status 1 when a finding meets this severity threshold.",
    ),
    exclude: list[str] | None = typer.Option(
        None,
        "--exclude",
        help="Glob pattern(s) to exclude from Python static analysis.",
    ),
    baseline: Path | None = typer.Option(
        None,
        "--baseline",
        help="Path to a previous JSON ScanReport to report only new findings.",
    ),
    save_history: bool = typer.Option(
        False,
        "--save-history",
        help="Save a timestamped scan snapshot to .pipsutra/history/.",
    ),
    ci: bool = typer.Option(
        False,
        "--ci",
        help="Emit compact CI-friendly summary output without interactive spinners.",
    ),
) -> None:
    """Run dependency inventory, OSV checks, and Python AST rules."""
    try:
        cfg = load_config(project)
    except (ValueError, OSError) as exc:
        console.print(f"[red]Configuration error:[/red] {exc}")
        raise typer.Exit(code=2) from exc

    effective_format = output_format or cfg.format
    effective_offline = offline or cfg.offline
    effective_timeout = timeout if timeout is not None else cfg.timeout
    effective_fail_on = fail_on or cfg.fail_on
    effective_excludes = [*cfg.exclude, *(exclude or [])]

    try:
        if not ci and effective_format == "text":
            with console.status("[bold]Running PipSutra scan...[/bold]"):
                report = scan_project(
                    project,
                    environment,
                    check_vulnerabilities=not no_osv,
                    check_static=not no_static,
                    network_timeout=effective_timeout,
                    offline=effective_offline,
                    exclude_patterns=effective_excludes or None,
                    license_allowlist=cfg.policy.license_allowlist,
                    license_denylist=cfg.policy.license_denylist,
                )
        else:
            report = scan_project(
                project,
                environment,
                check_vulnerabilities=not no_osv,
                check_static=not no_static,
                network_timeout=effective_timeout,
                offline=effective_offline,
                exclude_patterns=effective_excludes or None,
                license_allowlist=cfg.policy.license_allowlist,
                license_denylist=cfg.policy.license_denylist,
            )
        if cfg.suppressions:
            report = apply_suppressions(report, cfg.suppressions)
        if baseline is not None:
            report = apply_baseline(report, baseline)
        violations = evaluate_policy(report, cfg.policy)
        if violations:
            report = report.model_copy(update={"policy_violations": violations})
        if save_history:
            save_scan_snapshot(report)
    except (ValueError, OSError) as exc:
        console.print(f"[red]Scan failed:[/red] {exc}")
        raise typer.Exit(code=2) from exc

    if effective_format == "json":
        _write_output(report.model_dump_json(indent=2), output, "JSON")
    elif effective_format == "sarif":
        _write_output(report_to_sarif_json(report, indent=2), output, "SARIF")
    else:
        if ci:
            console.print(
                f"PipSutra {report.tool_version} | Risk: {report.risk.level} "
                f"({report.risk.score}/100) | Vulns: {len(report.vulnerabilities)} | "
                f"Static: {len(report.static_findings)} | "
                f"Policy violations: {len(report.policy_violations)} | "
                f"Checks: {report.checks}"
            )
        else:
            console.print(f"[bold]PipSutra scan:[/bold] {report.project_path}")
            console.print(
                f"Risk: [bold]{report.risk.level} ({report.risk.score}/100)[/bold]"
            )
            console.print(report.risk.explanation)
            if report.suppressed_count:
                console.print(
                    f"Suppressed findings: {report.suppressed_count} "
                    f"(expired rules: {len(report.expired_suppressions)})"
                )
            if report.baseline_diff is not None:
                bdiff = report.baseline_diff
                console.print(
                    f"Baseline diff: +{bdiff.new_vulnerabilities} new vulns, "
                    f"+{bdiff.new_static_findings} new static, "
                    f"{bdiff.unchanged_findings} unchanged, "
                    f"{bdiff.resolved_vulnerabilities + bdiff.resolved_static_findings}"
                    " resolved."
                )
            if report.vulnerabilities:
                table = Table(title="Known vulnerabilities (OSV)")
                for heading in (
                    "Package",
                    "Version",
                    "ID",
                    "Severity",
                    "Usage",
                    "Remediation",
                ):
                    table.add_column(heading)
                for finding in report.vulnerabilities:
                    extra = ", ".join(finding.cve_ids[:2])
                    vuln_label = (
                        f"{finding.vulnerability_id} ({extra})"
                        if extra and extra != finding.vulnerability_id
                        else finding.vulnerability_id
                    )
                    rem_text = (
                        finding.remediation.safe_version_range or "Review advisory"
                        if finding.remediation
                        else "—"
                    )
                    table.add_row(
                        finding.package,
                        finding.version,
                        vuln_label,
                        finding.severity,
                        finding.reachability_status,
                        rem_text,
                    )
                console.print(table)
            else:
                osv_status = report.checks["osv"]
                console.print(
                    "OSV findings: 0"
                    if osv_status == "completed"
                    else f"OSV: {osv_status}"
                )
            if report.static_findings:
                table = Table(title="Static analysis findings")
                for heading in (
                    "Severity",
                    "Confidence",
                    "Rule",
                    "Location",
                    "Finding",
                ):
                    table.add_column(heading)
                for sf in report.static_findings:
                    table.add_row(
                        sf.severity,
                        sf.confidence,
                        sf.rule_id,
                        f"{sf.file}:{sf.line}",
                        sf.title,
                    )
                console.print(table)
            else:
                console.print("Static findings: 0")
            for pv in report.policy_violations:
                console.print(
                    f"[red]Policy violation ({pv.policy}):[/red] {pv.message}"
                )
            for error in report.errors:
                console.print(f"[yellow]Warning:[/yellow] {error}")
        if output:
            _write_output(report.model_dump_json(indent=2), output, "JSON")

    blocked_by_severity = _has_blocking_findings(report, effective_fail_on)
    if blocked_by_severity:
        console.print(
            f"[red]Findings meet the --fail-on {effective_fail_on} threshold.[/red]"
        )
    if report.policy_violations:
        console.print("[red]One or more policy checks failed.[/red]")
    if blocked_by_severity or report.policy_violations:
        raise typer.Exit(code=1)


if __name__ == "__main__":
    app()
