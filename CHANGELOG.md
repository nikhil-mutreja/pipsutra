# Changelog

All notable changes to PipSutra are documented here.

## [0.2.2] - 2026-12-09

### Fixed

- Use absolute GitHub URLs in `README.md` so documentation, schema, changelog,
  security, and license links work on PyPI, and add `[project.urls]` metadata.

## [0.2.1] - 2026-12-01

### Fixed

- Avoid filename collisions in `save_scan_snapshot()` when multiple snapshots
  are written within the same clock tick on Windows.

## [0.2.0] - 2026-12-01

### Added

- Lockfile support for `poetry.lock`, `uv.lock`, and `Pipfile.lock`, plus
  Poetry `[tool.poetry]` and PEP 735 `[dependency-groups]` in `pyproject.toml`
  and backslash line continuations in `requirements.txt`.
- Resolution-source tracking (`installed`, `lockfile`, `declared`) and
  package vulnerability status (`vulnerable`, `unaffected`, `unknown`, `skipped`).
- OSV vulnerability intelligence upgrades: bounded retries with `Retry-After`
  support for HTTP 429/5xx, local JSON response caching (`PIPSUTRA_CACHE_DIR`
  or `~/.cache/pipsutra/osv`), `--offline` cache-only mode, alias
  deduplication, and extracted CVE/GHSA IDs, affected ranges, and fixed versions.
- Six new Python AST static analysis rules (`DG-PY-005` through `DG-PY-010`)
  covering hardcoded secrets/API keys, insecure TLS verification, unsafe YAML
  loading, weak cryptographic hashes, unsafe temporary-file usage, and risky
  deserialization patterns.
- SARIF v2.1.0 report generation (`--format sarif`) for GitHub Code Scanning.
- Baseline comparison (`--baseline`) to isolate newly introduced findings in CI.
- Configuration support via `.pipsutra.toml` (`pipsutra config init`),
  `[policy]` rules (`fail_on`, `allow_unknown_licenses`, `require_lockfile`,
  `license_allowlist`, `license_denylist`), `[[suppressions]]` with reasons and
  expiration dates, `--exclude` glob patterns, `--ci` compact output, and
  `pipsutra --version`.
- Static vulnerability reachability signals (`usage_detected`,
  `no_usage_detected`, `unknown`) via AST import inspection.
- Guidance-only remediation suggestions (patched version, safe range, major
  upgrade flag, and affected manifest/lockfile sources).
- License compliance inspection (`pipsutra licenses`) with source and confidence
  metadata.
- CycloneDX 1.5 and SPDX 2.3 SBOM generation (`pipsutra sbom`).
- Package health and maintenance risk indicators (`pipsutra health`) from PyPI
  metadata with local caching and `--offline` support.
- Pull-request dependency change review (`pipsutra diff`) and local scan
  history/trend tracking (`pipsutra scan --save-history` and `pipsutra history`).

### Limitations

- Lockfile parsing reads resolved versions from lockfiles without running a full
  package solver; dynamic `pyproject.toml` fields and `-r`/`-e`/VCS
  requirements remain unsupported.
- Offline mode depends on previously cached OSV responses; uncached packages are
  marked `unknown` and result in an incomplete scan (`UNKNOWN` risk level).
- AST rules remain syntactic pattern detectors without taint or dataflow
  analysis and can produce false positives and false negatives.

## [0.1.0] - 2026-12-01

### Added

- Read declared dependencies from `requirements.txt` and PEP 621 dependency
  fields in `pyproject.toml`.
- Inspect installed distribution metadata without importing package modules.
- Infer direct/transitive dependency reachability from installed metadata.
- Query exact installed PyPI package versions through the OSV batch API.
- Four explainable Python AST rules: `DG-PY-001` (`eval`/`exec`),
  `DG-PY-002` (`os.system`), `DG-PY-003` (subprocess `shell=True`),
  `DG-PY-004` (`pickle.loads`).
- Versioned JSON scan reports and terminal summaries.
- Severity-based CI exit gating with `--fail-on`.
- Cross-platform CI (Linux, Windows, macOS; Python 3.11–3.13).
- PyPI Trusted Publishing release workflow.
- Developer attribution: Nikhil Mutreja.
- Apache-2.0 license.

### Limitations

- No lockfile-native dependency resolution, package provenance verification,
  dynamic sandboxing, malware verdicts, or automatic remediation.
- Vulnerability coverage depends on OSV availability and data quality.
- Static rules are intentionally limited and can produce false positives and
  false negatives.
- The aggregate risk score is a heuristic, not a calibrated probability or
  safety certification.
- Marker evaluation reflects the running interpreter/platform only.
