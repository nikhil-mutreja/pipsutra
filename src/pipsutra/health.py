from __future__ import annotations

import json
import os
import re
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from pipsutra.models import Inventory, Package, PackageHealth, VulnerabilityFinding

_DEFAULT_PYPI_CACHE_TTL = 86400
_STALE_DAYS_THRESHOLD = 730  # 2 years


def default_pypi_cache_dir() -> Path:
    env_dir = os.environ.get("PIPSUTRA_PYPI_CACHE_DIR")
    if env_dir:
        return Path(env_dir).expanduser()
    return Path.home() / ".cache" / "pipsutra" / "pypi"


def _cache_path(cache_dir: Path, normalized_name: str) -> Path:
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", normalized_name)
    return cache_dir / f"{safe}.json"


def _read_pypi_cache(
    cache_dir: Path, normalized_name: str, *, allow_expired: bool
) -> dict[str, Any] | None:
    path = _cache_path(cache_dir, normalized_name)
    if not path.is_file():
        return None
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(payload, dict):
        return None
    cached_at = payload.get("cached_at")
    data = payload.get("data")
    if not isinstance(cached_at, (int, float)) or not isinstance(data, dict):
        return None
    if not allow_expired and (time.time() - float(cached_at)) > _DEFAULT_PYPI_CACHE_TTL:
        return None
    return data


def _write_pypi_cache(
    cache_dir: Path, normalized_name: str, data: dict[str, Any]
) -> None:
    try:
        cache_dir.mkdir(parents=True, exist_ok=True)
        _cache_path(cache_dir, normalized_name).write_text(
            json.dumps({"cached_at": time.time(), "data": data}), encoding="utf-8"
        )
    except OSError:
        return


def _fetch_pypi_metadata(package_name: str, *, timeout: float) -> dict[str, Any]:
    url = f"https://pypi.org/pypi/{package_name}/json"
    req = Request(url, headers={"Accept": "application/json"})
    with urlopen(req, timeout=timeout) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError("PyPI metadata response was not a JSON object")
    return data


def _parse_release_age_days(
    releases: dict[str, Any], version: str | None
) -> int | None:
    if not version or not isinstance(releases, dict):
        return None
    files = releases.get(version)
    if not isinstance(files, list) or not files:
        return None
    timestamps: list[datetime] = []
    for item in files:
        if not isinstance(item, dict):
            continue
        raw_ts = item.get("upload_time_iso_8601")
        if isinstance(raw_ts, str):
            try:
                dt = datetime.fromisoformat(raw_ts.replace("Z", "+00:00"))
                timestamps.append(dt)
            except ValueError:
                continue
    if not timestamps:
        return None
    latest_ts = max(timestamps)
    return max(0, (datetime.now(UTC) - latest_ts).days)


def _build_health_record(
    pkg: Package,
    pypi_data: dict[str, Any] | None,
    advisory_count: int,
    *,
    source: str,
) -> PackageHealth:
    signals: list[str] = []
    if advisory_count > 0:
        signals.append(f"{advisory_count} known advisory(ies)")

    if pypi_data is None:
        if not pkg.metadata_complete:
            signals.append("Incomplete local distribution metadata")
        return PackageHealth(
            package=pkg.name,
            normalized_name=pkg.normalized_name,
            version=pkg.version,
            known_advisories=advisory_count,
            metadata_incomplete=not pkg.metadata_complete,
            signals=signals or ["PyPI metadata unavailable"],
            source="local_only",
        )

    info = pypi_data.get("info") or {}
    releases = pypi_data.get("releases") or {}
    latest_version = str(info.get("version")) if info.get("version") else None
    age_days = _parse_release_age_days(releases, latest_version)

    version_files = releases.get(pkg.version) if isinstance(releases, dict) else None
    yanked = False
    if isinstance(version_files, list) and version_files:
        yanked = all(
            isinstance(f, dict) and bool(f.get("yanked")) for f in version_files
        )

    classifiers = info.get("classifiers") or []
    inactive_classifier = any(
        isinstance(c, str) and "7 - Inactive" in c for c in classifiers
    )
    stale = age_days is not None and age_days > _STALE_DAYS_THRESHOLD
    deprecated_or_inactive = yanked or inactive_classifier or stale

    has_urls = bool(info.get("project_urls") or info.get("home_page"))
    has_maint = bool(info.get("author") or info.get("maintainer"))
    metadata_incomplete = (not has_urls) or (not has_maint)

    if yanked:
        signals.append(f"Installed/locked version {pkg.version} is yanked on PyPI")
    if inactive_classifier:
        signals.append("Marked as Inactive in PyPI classifiers")
    if stale and age_days is not None:
        signals.append(f"Latest release is {age_days} days old (>2 years)")
    if latest_version and latest_version != pkg.version:
        signals.append(f"Newer version {latest_version} available")
    if metadata_incomplete:
        signals.append("Missing author/maintainer or project URL metadata")

    source_lit: Literal["pypi", "cache", "local_only"] = (
        "cache" if source == "cache" else "pypi"
    )
    return PackageHealth(
        package=pkg.name,
        normalized_name=pkg.normalized_name,
        version=pkg.version,
        latest_version=latest_version,
        latest_release_age_days=age_days,
        yanked=yanked,
        deprecated_or_inactive=deprecated_or_inactive,
        known_advisories=advisory_count,
        metadata_incomplete=metadata_incomplete,
        signals=signals,
        source=source_lit,
    )


def inspect_package_health(
    inventory: Inventory,
    vulnerabilities: list[VulnerabilityFinding] | None = None,
    *,
    offline: bool = False,
    timeout: float = 10.0,
    cache_dir: Path | None = None,
) -> tuple[list[PackageHealth], list[str]]:
    """Collect non-verdict package health and maintenance signals."""
    resolved_cache = cache_dir if cache_dir is not None else default_pypi_cache_dir()
    advisories: dict[str, int] = {}
    for vf in vulnerabilities or []:
        norm = vf.package.lower().replace("_", "-")
        advisories[norm] = advisories.get(norm, 0) + 1

    records: list[PackageHealth] = []
    warnings: list[str] = []

    for pkg in inventory.packages:
        adv_count = advisories.get(pkg.normalized_name, 0)
        cached = _read_pypi_cache(
            resolved_cache, pkg.normalized_name, allow_expired=offline
        )
        if cached is not None:
            records.append(_build_health_record(pkg, cached, adv_count, source="cache"))
            continue

        if offline:
            warnings.append(f"Offline mode: no cached PyPI metadata for {pkg.name}.")
            records.append(
                _build_health_record(pkg, None, adv_count, source="local_only")
            )
            continue

        try:
            data = _fetch_pypi_metadata(pkg.name, timeout=timeout)
            _write_pypi_cache(resolved_cache, pkg.normalized_name, data)
            records.append(_build_health_record(pkg, data, adv_count, source="pypi"))
        except (HTTPError, URLError, TimeoutError, OSError, ValueError) as exc:
            warnings.append(
                f"PyPI health lookup failed for {pkg.name}: {type(exc).__name__}"
            )
            records.append(
                _build_health_record(pkg, None, adv_count, source="local_only")
            )

    return records, warnings
