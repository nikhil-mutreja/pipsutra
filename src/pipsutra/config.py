from __future__ import annotations

import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from pipsutra.models import PolicyViolation, ScanReport, SuppressionRecord

FailOnLevel = Literal["none", "low", "medium", "high", "critical"]
OutputFormat = Literal["text", "json", "sarif"]

DEFAULT_CONFIG_FILENAME = ".pipsutra.toml"


@dataclass
class PolicyConfig:
    fail_on: FailOnLevel = "none"
    allow_unknown_licenses: bool = True
    require_lockfile: bool = False
    license_allowlist: list[str] = field(default_factory=list)
    license_denylist: list[str] = field(default_factory=list)


@dataclass
class PipSutraConfig:
    fail_on: FailOnLevel = "none"
    exclude: list[str] = field(default_factory=list)
    offline: bool = False
    timeout: float = 15.0
    format: OutputFormat = "text"
    policy: PolicyConfig = field(default_factory=PolicyConfig)
    suppressions: list[SuppressionRecord] = field(default_factory=list)


def generate_default_config() -> str:
    return (
        "# PipSutra configuration\n"
        'format = "text"\n'
        "offline = false\n"
        "timeout = 15.0\n"
        'exclude = ["tests/**", "migrations/**"]\n\n'
        "[policy]\n"
        'fail_on = "none"\n'
        "allow_unknown_licenses = true\n"
        "require_lockfile = false\n"
        "license_allowlist = []\n"
        "license_denylist = []\n"
    )


def _parse_policy(raw_policy: object, fallback_fail_on: FailOnLevel) -> PolicyConfig:
    policy = PolicyConfig(fail_on=fallback_fail_on)
    if not isinstance(raw_policy, dict):
        return policy
    if "fail_on" in raw_policy and str(raw_policy["fail_on"]).lower() in {
        "none",
        "low",
        "medium",
        "high",
        "critical",
    }:
        policy.fail_on = str(raw_policy["fail_on"]).lower()  # type: ignore[assignment]
    if isinstance(raw_policy.get("allow_unknown_licenses"), bool):
        policy.allow_unknown_licenses = bool(raw_policy["allow_unknown_licenses"])
    if isinstance(raw_policy.get("require_lockfile"), bool):
        policy.require_lockfile = bool(raw_policy["require_lockfile"])
    raw_allow = raw_policy.get("license_allowlist")
    if isinstance(raw_allow, list):
        policy.license_allowlist = [str(item) for item in raw_allow]
    raw_deny = raw_policy.get("license_denylist")
    if isinstance(raw_deny, list):
        policy.license_denylist = [str(item) for item in raw_deny]
    return policy


def _parse_suppressions(raw_suppressions: object) -> list[SuppressionRecord]:
    if not isinstance(raw_suppressions, list):
        return []
    records: list[SuppressionRecord] = []
    for item in raw_suppressions:
        if not isinstance(item, dict):
            continue
        finding_id = item.get("finding_id")
        reason = item.get("reason")
        if not isinstance(finding_id, str) or not finding_id.strip():
            continue
        if not isinstance(reason, str) or not reason.strip():
            continue
        target = item.get("target")
        expires = item.get("expires")
        records.append(
            SuppressionRecord(
                finding_id=finding_id.strip(),
                target=str(target).strip() if isinstance(target, str) else None,
                reason=reason.strip(),
                expires=str(expires).strip() if isinstance(expires, str) else None,
            )
        )
    return records


def load_config(project_path: Path) -> PipSutraConfig:
    """Load configuration from .pipsutra.toml, pipsutra.toml, or pyproject.toml."""
    raw: dict[str, object] = {}
    for candidate in (
        project_path / ".pipsutra.toml",
        project_path / "pipsutra.toml",
    ):
        if candidate.is_file():
            try:
                loaded = tomllib.loads(candidate.read_text(encoding="utf-8"))
            except tomllib.TOMLDecodeError as exc:
                raise ValueError(f"Malformed {candidate.name}: {exc}") from exc
            if isinstance(loaded, dict):
                raw = loaded
            break
    else:
        pyproject = project_path / "pyproject.toml"
        if pyproject.is_file():
            try:
                loaded = tomllib.loads(pyproject.read_text(encoding="utf-8"))
            except tomllib.TOMLDecodeError:
                loaded = {}
            tool_section = loaded.get("tool", {})
            if isinstance(tool_section, dict) and isinstance(
                tool_section.get("pipsutra"), dict
            ):
                raw = tool_section["pipsutra"]

    cfg = PipSutraConfig()
    if "fail_on" in raw and str(raw["fail_on"]).lower() in {
        "none",
        "low",
        "medium",
        "high",
        "critical",
    }:
        cfg.fail_on = str(raw["fail_on"]).lower()  # type: ignore[assignment]
    if "format" in raw and str(raw["format"]).lower() in {"text", "json", "sarif"}:
        cfg.format = str(raw["format"]).lower()  # type: ignore[assignment]
    if isinstance(raw.get("offline"), bool):
        cfg.offline = bool(raw["offline"])
    raw_timeout = raw.get("timeout")
    if isinstance(raw_timeout, (int, float)) and not isinstance(raw_timeout, bool):
        timeout_val = float(raw_timeout)
        if 1.0 <= timeout_val <= 120.0:
            cfg.timeout = timeout_val
    raw_exclude = raw.get("exclude")
    if isinstance(raw_exclude, list):
        cfg.exclude = [str(item) for item in raw_exclude]

    cfg.policy = _parse_policy(raw.get("policy"), cfg.fail_on)
    cfg.fail_on = cfg.policy.fail_on
    cfg.suppressions = _parse_suppressions(raw.get("suppressions"))
    return cfg


def evaluate_policy(report: ScanReport, policy: PolicyConfig) -> list[PolicyViolation]:
    """Evaluate configured project policy rules against a ScanReport."""
    violations: list[PolicyViolation] = []
    if policy.require_lockfile and not report.inventory.lockfiles_used:
        violations.append(
            PolicyViolation(
                policy="require_lockfile",
                message=(
                    "Policy requires a lockfile (poetry.lock, uv.lock, or "
                    "Pipfile.lock), but none was found."
                ),
                severity="MEDIUM",
            )
        )

    for lic in report.licenses:
        if lic.status == "denied":
            violations.append(
                PolicyViolation(
                    policy="license_policy",
                    message=(
                        f"Package {lic.package}=={lic.version} has disallowed "
                        f"license: {lic.license}."
                    ),
                    severity="HIGH",
                )
            )
        elif lic.status == "unknown" and not policy.allow_unknown_licenses:
            violations.append(
                PolicyViolation(
                    policy="allow_unknown_licenses",
                    message=(
                        f"Package {lic.package}=={lic.version} has unknown or "
                        "missing license metadata."
                    ),
                    severity="MEDIUM",
                )
            )

    return violations
