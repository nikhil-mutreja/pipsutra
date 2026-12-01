from __future__ import annotations

import json
from pathlib import Path

import pytest

from pipsutra.discovery import (
    build_inventory,
    discover_pipfile_lock,
    discover_poetry_lock,
    discover_pyproject,
    discover_requirements,
    discover_uv_lock,
)


def test_requirements_line_continuations(tmp_path: Path) -> None:
    manifest = tmp_path / "requirements.txt"
    manifest.write_text(
        "requests>=2.31 \\\n    --hash=sha256:deadbeef\nhttpx==0.27.0\n",
        encoding="utf-8",
    )
    deps = discover_requirements(manifest)
    assert [d.normalized_name for d in deps] == ["requests", "httpx"]


def test_pyproject_poetry_and_dependency_groups(tmp_path: Path) -> None:
    manifest = tmp_path / "pyproject.toml"
    manifest.write_text(
        "[tool.poetry.dependencies]\n"
        'python = "^3.11"\n'
        'requests = "^2.31"\n'
        "[tool.poetry.group.dev.dependencies]\n"
        'pytest = "^8.0"\n'
        "[dependency-groups]\n"
        'lint = ["ruff>=0.5"]\n',
        encoding="utf-8",
    )
    deps = discover_pyproject(manifest)
    by_name = {d.normalized_name: d for d in deps}
    assert "python" not in by_name
    assert by_name["requests"].group == "main"
    assert by_name["pytest"].group == "dev"
    assert by_name["ruff"].group == "lint"


def test_discover_poetry_lock_valid_and_edges(tmp_path: Path) -> None:
    lock = tmp_path / "poetry.lock"
    lock.write_text(
        '[[package]]\nname = "requests"\nversion = "2.31.0"\n'
        '[package.dependencies]\nurllib3 = ">=1.21.1,<3"\n'
        '[[package]]\nname = "urllib3"\nversion = "2.2.1"\n',
        encoding="utf-8",
    )
    pkgs, edges, warnings = discover_poetry_lock(lock)
    assert warnings == []
    assert [(p.normalized_name, p.version, p.resolution_source) for p in pkgs] == [
        ("requests", "2.31.0", "lockfile"),
        ("urllib3", "2.2.1", "lockfile"),
    ]
    assert [(e.parent, e.child) for e in edges] == [("requests", "urllib3")]


def test_discover_uv_lock_valid_and_skips_virtual_root(tmp_path: Path) -> None:
    lock = tmp_path / "uv.lock"
    lock.write_text(
        "version = 1\n"
        '[[package]]\nname = "my-app"\nversion = "0.1.0"\n'
        'source = { virtual = "." }\n'
        'dependencies = [{ name = "httpx" }]\n'
        '[[package]]\nname = "httpx"\nversion = "0.27.0"\n'
        'dependencies = [{ name = "anyio" }]\n'
        '[[package]]\nname = "anyio"\nversion = "4.4.0"\n',
        encoding="utf-8",
    )
    pkgs, edges, warnings = discover_uv_lock(lock)
    assert warnings == []
    assert [p.normalized_name for p in pkgs] == ["httpx", "anyio"]
    assert [(e.parent, e.child) for e in edges] == [("httpx", "anyio")]


def test_discover_pipfile_lock_valid_and_unpinned_warning(tmp_path: Path) -> None:
    lock = tmp_path / "Pipfile.lock"
    lock.write_text(
        json.dumps(
            {
                "default": {
                    "flask": {"version": "==3.0.3"},
                    "unpinned": {"version": "*"},
                },
                "develop": {"pytest": {"version": "==8.2.0"}},
            }
        ),
        encoding="utf-8",
    )
    pkgs, declared, warnings = discover_pipfile_lock(lock)
    assert {(p.normalized_name, p.version) for p in pkgs} == {
        ("flask", "3.0.3"),
        ("pytest", "8.2.0"),
    }
    assert len(declared) == 3
    assert any("unpinned" in w for w in warnings)


@pytest.mark.parametrize(
    "filename,content",
    [
        ("poetry.lock", "[[package\nbroken toml"),
        ("uv.lock", "[[package\nbroken toml"),
        ("Pipfile.lock", "{not json"),
        ("pyproject.toml", "[project\nbroken"),
    ],
)
def test_malformed_manifests_and_lockfiles_raise_value_error(
    tmp_path: Path, filename: str, content: str
) -> None:
    project = tmp_path / "project"
    env = tmp_path / "env"
    project.mkdir()
    env.mkdir()
    (project / filename).write_text(content, encoding="utf-8")
    with pytest.raises(ValueError, match="Malformed"):
        build_inventory(project, env)


def test_lockfile_resolves_packages_without_installed_env(tmp_path: Path) -> None:
    project = tmp_path / "project"
    env = tmp_path / "empty-env"
    project.mkdir()
    env.mkdir()
    (project / "pyproject.toml").write_text(
        '[project]\nname = "demo"\nversion = "0.1.0"\n'
        'dependencies = ["requests>=2.31"]\n',
        encoding="utf-8",
    )
    (project / "poetry.lock").write_text(
        '[[package]]\nname = "requests"\nversion = "2.31.0"\n'
        '[package.dependencies]\nurllib3 = ">=2"\n'
        '[[package]]\nname = "urllib3"\nversion = "2.2.1"\n',
        encoding="utf-8",
    )
    inv = build_inventory(project, env)
    assert inv.lockfiles_used == ["poetry.lock"]
    assert inv.missing_declared == []
    assert inv.discovery_status == "complete"
    by_name = {p.normalized_name: p for p in inv.packages}
    assert by_name["requests"].resolution_source == "lockfile"
    assert by_name["requests"].direct is True
    assert by_name["requests"].dependency_depth == 0
    assert by_name["urllib3"].dependency_depth == 1


def test_lockfile_installed_version_mismatch_warns(tmp_path: Path) -> None:
    project = tmp_path / "project"
    env = tmp_path / ".venv"
    site_packages = env / "lib" / "python3.12" / "site-packages"
    project.mkdir()
    site_packages.mkdir(parents=True)
    (project / "poetry.lock").write_text(
        '[[package]]\nname = "demo-lib"\nversion = "2.0.0"\n',
        encoding="utf-8",
    )
    dist_info = site_packages / "demo_lib-1.0.0.dist-info"
    dist_info.mkdir()
    (dist_info / "METADATA").write_text(
        "Metadata-Version: 2.1\nName: demo-lib\nVersion: 1.0.0\n\n",
        encoding="utf-8",
    )
    inv = build_inventory(project, env)
    assert inv.discovery_status == "partial"
    assert any("Version mismatch" in w for w in inv.warnings)
