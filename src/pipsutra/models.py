from __future__ import annotations

from datetime import UTC, datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class Dependency(BaseModel):
    model_config = ConfigDict(frozen=True)
    name: str
    normalized_name: str
    specifier: str = ""
    source: str
    group: str = "main"
    marker: str | None = None
    active: bool = True
    direct: bool = True


class Package(BaseModel):
    model_config = ConfigDict(frozen=True)
    name: str
    normalized_name: str
    version: str
    location: str | None = None
    direct: bool = False
    dependency_depth: int | None = None
    metadata_complete: bool = True
    resolution_source: Literal["installed", "lockfile", "declared"] = "installed"
    vulnerability_status: Literal["vulnerable", "unaffected", "unknown", "skipped"] = (
        "unknown"
    )


class DependencyEdge(BaseModel):
    model_config = ConfigDict(frozen=True)
    parent: str
    child: str
    requirement: str | None = None
    marker: str | None = None


class RemediationSuggestion(BaseModel):
    model_config = ConfigDict(frozen=True)
    package: str
    current_version: str
    suggested_version: str | None = None
    safe_version_range: str | None = None
    is_major_upgrade: bool | None = None
    manifest_sources: list[str] = Field(default_factory=list)
    guidance: str


class VulnerabilityFinding(BaseModel):
    model_config = ConfigDict(frozen=True)
    package: str
    version: str
    vulnerability_id: str
    summary: str = ""
    details: str = ""
    aliases: list[str] = Field(default_factory=list)
    cve_ids: list[str] = Field(default_factory=list)
    ghsa_ids: list[str] = Field(default_factory=list)
    affected_ranges: list[str] = Field(default_factory=list)
    fixed_versions: list[str] = Field(default_factory=list)
    references: list[str] = Field(default_factory=list)
    severity: str = "UNKNOWN"
    source: str = "OSV"
    from_cache: bool = False
    reachability_status: Literal["usage_detected", "no_usage_detected", "unknown"] = (
        "unknown"
    )
    usage_locations: list[str] = Field(default_factory=list)
    remediation: RemediationSuggestion | None = None


class StaticFinding(BaseModel):
    model_config = ConfigDict(frozen=True)
    rule_id: str
    title: str
    severity: Literal["LOW", "MEDIUM", "HIGH"]
    confidence: Literal["LOW", "MEDIUM", "HIGH"]
    message: str
    file: str
    line: int
    column: int | None = None
    evidence: str
    recommendation: str


class RiskSummary(BaseModel):
    model_config = ConfigDict(frozen=True)
    score: int = Field(ge=0, le=100)
    level: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL", "UNKNOWN"]
    explanation: str


class LicenseInfo(BaseModel):
    model_config = ConfigDict(frozen=True)
    package: str
    normalized_name: str
    version: str
    license: str
    source: str
    confidence: Literal["HIGH", "MEDIUM", "LOW"]
    status: Literal["allowed", "denied", "unknown"] = "allowed"


class PackageHealth(BaseModel):
    model_config = ConfigDict(frozen=True)
    package: str
    normalized_name: str
    version: str
    latest_version: str | None = None
    latest_release_age_days: int | None = None
    yanked: bool = False
    deprecated_or_inactive: bool = False
    known_advisories: int = 0
    metadata_incomplete: bool = False
    signals: list[str] = Field(default_factory=list)
    source: Literal["pypi", "cache", "local_only"] = "local_only"


class SuppressionRecord(BaseModel):
    model_config = ConfigDict(frozen=True)
    finding_id: str
    target: str | None = None
    reason: str
    expires: str | None = None
    expired: bool = False


class PolicyViolation(BaseModel):
    model_config = ConfigDict(frozen=True)
    policy: str
    message: str
    severity: Literal["LOW", "MEDIUM", "HIGH"] = "MEDIUM"


class BaselineDiff(BaseModel):
    model_config = ConfigDict(frozen=True)
    baseline_path: str
    new_vulnerabilities: int = 0
    resolved_vulnerabilities: int = 0
    new_static_findings: int = 0
    resolved_static_findings: int = 0
    unchanged_findings: int = 0


class Inventory(BaseModel):
    schema_version: Literal["1.0"] = "1.0"
    generated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    project_path: str
    environment_path: str
    declared_dependencies: list[Dependency] = Field(default_factory=list)
    packages: list[Package] = Field(default_factory=list)
    edges: list[DependencyEdge] = Field(default_factory=list)
    lockfiles_used: list[str] = Field(default_factory=list)
    missing_declared: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    discovery_status: Literal["complete", "partial"] = "complete"


class ScanReport(BaseModel):
    schema_version: Literal["1.0"] = "1.0"
    tool: str = "PipSutra"
    tool_version: str
    generated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    project_path: str
    environment_path: str
    inventory: Inventory
    vulnerabilities: list[VulnerabilityFinding] = Field(default_factory=list)
    static_findings: list[StaticFinding] = Field(default_factory=list)
    risk: RiskSummary
    checks: dict[str, str] = Field(default_factory=dict)
    errors: list[str] = Field(default_factory=list)
    offline: bool = False
    osv_cache_hits: int = 0
    osv_unknown_packages: list[str] = Field(default_factory=list)
    baseline_diff: BaselineDiff | None = None
    licenses: list[LicenseInfo] = Field(default_factory=list)
    suppressed_count: int = 0
    expired_suppressions: list[SuppressionRecord] = Field(default_factory=list)
    policy_violations: list[PolicyViolation] = Field(default_factory=list)
