# PipSutra

**Know what your dependencies bring into your project.**

**Developed by Nikhil Mutreja.**

PipSutra is a dependency trust and security inspector for Python projects. It
inventories declared manifests, lockfiles, and installed environments, checks
resolved/installed dependencies against the
[OSV vulnerability database](https://osv.dev/) (with caching and offline mode),
applies explainable Python AST rules to project source code, and exports JSON
or SARIF v2.1.0 reports.

> **Release scope:** v0.2.0 is an alpha release. Its checks are evidence-based
> signals, not proof that a project or package is safe. Static rules can produce
> false positives and false negatives. Vulnerability results depend on OSV data,
> cache freshness, and network availability. Package provenance/attestation
> verification, full dependency solving, dynamic analysis, and malware verdicts
> are not included in this release.

## What it checks

| Capability | v0.2.0 behavior |
|---|---|
| Dependency inventory | Reads `requirements.txt`, `pyproject.toml` (PEP 621, PEP 735, Poetry), `poetry.lock`, `uv.lock`, `Pipfile.lock`, and installed distribution metadata |
| Dependency graph | Infers edges from installed `Requires-Dist` metadata and lockfile dependency tables |
| Vulnerabilities | Queries OSV with retries, local caching, `--offline` mode, alias deduplication, CVE/GHSA IDs, affected ranges, static reachability signals, and guidance-only remediation |
| Source checks | Applies 10 documented AST rules (`DG-PY-001`–`DG-PY-010`) with `--exclude` glob support |
| Licenses & Health | Inspects license metadata with confidence (`pipsutra licenses`) and PyPI maintenance signals (`pipsutra health`) |
| SBOM & Reports | Terminal summary, versioned JSON, SARIF v2.1.0 (`--format sarif`), CycloneDX 1.5 & SPDX 2.3 (`pipsutra sbom`) |
| CI/CD & Trends | `--fail-on`, `[policy]` rules, `[[suppressions]]` with expiry, `--baseline`, `pipsutra diff`, and `pipsutra history` |
| Risk summary | Transparent heuristic for prioritization; not a probability or safety verdict |

### Static rules

| Rule | Pattern | Default Severity | Typical Confidence |
|---|---|---|---|
| `DG-PY-001` | `eval()` or `exec()` dynamic code execution | HIGH | HIGH |
| `DG-PY-002` | `os.system()` shell command execution | MEDIUM | MEDIUM |
| `DG-PY-003` | `subprocess.*` with literal `shell=True` | HIGH | HIGH |
| `DG-PY-004` | `pickle.loads()` deserialization | HIGH | HIGH |
| `DG-PY-005` | Hardcoded secrets, tokens, or private keys | HIGH / MEDIUM | HIGH / MEDIUM |
| `DG-PY-006` | Insecure TLS (`verify=False`, `ssl._create_unverified_context`, `ssl.CERT_NONE`) | HIGH | HIGH / MEDIUM |
| `DG-PY-007` | Unsafe YAML loading (`yaml.load()` without `SafeLoader`, `yaml.unsafe_load()`) | HIGH | HIGH |
| `DG-PY-008` | Weak cryptographic hashes (`hashlib.md5`, `hashlib.sha1` without `usedforsecurity=False`) | MEDIUM | MEDIUM |
| `DG-PY-009` | Potentially unsafe temp files (`tempfile.mktemp`, hardcoded `/tmp/` `open()`) | MEDIUM | HIGH / LOW |
| `DG-PY-010` | Risky deserialization (`pickle.load`, `marshal`, `shelve`, `dill`, `cloudpickle`, `jsonpickle`) | HIGH | HIGH |

These rules identify syntactic code patterns, not malicious intent or proven
exploitability. `severity` reflects potential impact, while `confidence`
reflects how reliably the syntactic pattern indicates a real issue. For example:
- `DG-PY-005` can match test fixtures or non-secret strings assigned to
  sensitive-sounding variable names.
- `DG-PY-008` flags MD5/SHA-1 when `usedforsecurity=False` is not specified, even
  if used for non-security checksums.
- `DG-PY-009` flags hardcoded `/tmp/` paths with `LOW` confidence.
- PipSutra does not perform taint analysis, interprocedural dataflow analysis, or
  semantic sandboxing; absence of findings does not prove code is safe.

## Install

Python 3.11 or newer is required.

```bash
python -m venv .venv
# Linux/macOS
source .venv/bin/activate
# Windows PowerShell: .venv\Scripts\Activate.ps1
python -m pip install pipsutra

# Verify the installed version
pipsutra --version
```

For development from a source checkout:

```bash
python -m pip install -e ".[dev]"
```

## Quick start

Run a complete scan (OSV requires an internet connection on first query):

```bash
pipsutra scan --project .
```

Export a JSON report:

```bash
pipsutra scan --project . --format json --output pipsutra-report.json
```

Export a SARIF v2.1.0 report for GitHub Code Scanning:

```bash
pipsutra scan --project . --format sarif --output results.sarif
```

Run in offline mode using cached OSV responses (uncached packages are marked
`unknown` and force an incomplete `UNKNOWN` risk level):

```bash
pipsutra scan --project . --offline
```

Skip OSV checks entirely:

```bash
pipsutra scan --project . --no-osv
```

Gate CI on findings at or above a severity threshold:

```bash
pipsutra scan --project . --fail-on high --ci
```

Compare against a baseline JSON report so CI only fails on newly introduced
findings:

```bash
pipsutra scan --project . --baseline baseline.json --fail-on high
```

Initialize a `.pipsutra.toml` configuration file:

```bash
pipsutra config init
```

Exclude paths from static analysis:

```bash
pipsutra scan --project . --exclude "tests/**" --exclude "docs/**"
```

Run only dependency inventory:

```bash
pipsutra inventory --project . --output pipsutra-inventory.json
```

Generate a CycloneDX 1.5 or SPDX 2.3 SBOM:

```bash
pipsutra sbom --project . --format cyclonedx --output sbom.cdx.json
pipsutra sbom --project . --format spdx --output sbom.spdx.json
```

Inspect dependency licenses and package health signals:

```bash
pipsutra licenses --project .
pipsutra health --project .
```

Compare two scan reports (e.g. `main` vs feature branch) or track local scan
history:

```bash
pipsutra diff main-report.json branch-report.json
pipsutra scan --project . --save-history
pipsutra history --project .
```

### Exit codes

- `0`: Scan completed and no findings met the `--fail-on` threshold.
- `1`: One or more findings met or exceeded the `--fail-on` severity threshold.
- `2`: Invalid configuration, unreadable/malformed manifest or lockfile, invalid
  baseline file, or missing project/environment directory.

## GitHub Actions example

```yaml
name: PipSutra Security Scan

on: [push, pull_request]

jobs:
  pipsutra:
    runs-on: ubuntu-latest
    permissions:
      security-events: write
      contents: read
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - run: python -m pip install pipsutra
      - run: pipsutra scan --project . --format sarif --output results.sarif --fail-on high --ci
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: results.sarif
```

## How dependency discovery works

- Declared dependencies are read from `requirements.txt` (including backslash
  line continuations) and `pyproject.toml` (`[project].dependencies`,
  `[project].optional-dependencies`, `[dependency-groups]`, and
  `[tool.poetry]`).
- Lockfile-resolved packages are read from `poetry.lock`, `uv.lock`, and
  `Pipfile.lock` (`resolution_source="lockfile"`).
- Installed distributions are read from metadata in the selected environment
  (`resolution_source="installed"`); PipSutra does not import or execute
  installed package modules.
- When both an installed environment and a lockfile are present, version
  mismatches are surfaced as warnings and mark `discovery_status="partial"`.

This is not a full dependency solver. Dynamic `pyproject.toml` fields, nested
`-r`/`-c` requirements, editable `-e` installs, and VCS URLs are not resolved.

## Privacy, caching, and network behavior

- Inventory and AST checks run locally.
- The OSV check sends package names, versions, and the PyPI ecosystem identifier
  to the public OSV API. It does not upload project source files.
- OSV responses are cached per `(package, version)` under
  `$PIPSUTRA_CACHE_DIR` or `~/.cache/pipsutra/osv` (24-hour TTL for online
  queries).
- `--offline` reads cached responses (including expired entries) without network
  requests; packages without cached data are marked `unknown` and reflected in
  scan completeness (`checks.osv` is `partial` or `failed`, never a false clean
  scan).

## Understanding the risk score

The score adds fixed weights for detected findings and caps the result at 100:

| Finding severity | Weight |
|---|---:|
| LOW | 5 |
| MEDIUM | 15 |
| HIGH | 25 |
| CRITICAL | 35 |
| UNKNOWN | 8 |

Score bands are 0–19 LOW, 20–44 MEDIUM, 45–74 HIGH, and 75–100 CRITICAL.
Incomplete checks force the overall level to `UNKNOWN`. The score is a
prioritization heuristic, not a calibrated probability or safety certification.
The JSON report schema is published at
[`docs/schemas/scan-report.schema.json`](https://github.com/nikhil-mutreja/pipsutra/blob/main/docs/schemas/scan-report.schema.json).

## Development

```bash
python -m pip install -e ".[dev]"
pytest
ruff check .
ruff format --check .
mypy src
```

## Changelog

See [CHANGELOG.md](https://github.com/nikhil-mutreja/pipsutra/blob/main/CHANGELOG.md).

## Releasing

See [docs/RELEASING.md](https://github.com/nikhil-mutreja/pipsutra/blob/main/docs/RELEASING.md) for the release workflow and the
required PyPI Trusted Publishing setup.

## Security reporting

Please see [SECURITY.md](https://github.com/nikhil-mutreja/pipsutra/blob/main/SECURITY.md). Do not use PipSutra as the sole control
for production security decisions.

## License

Apache-2.0. See [LICENSE](https://github.com/nikhil-mutreja/pipsutra/blob/main/LICENSE) and [NOTICE](https://github.com/nikhil-mutreja/pipsutra/blob/main/NOTICE).
