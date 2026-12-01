from __future__ import annotations

from pathlib import Path

from pipsutra.static_analysis import scan_python_source


def test_dg_py_005_hardcoded_secrets_positive_and_negative(tmp_path: Path) -> None:
    (tmp_path / "secrets.py").write_text(
        'AWS_KEY = "AKIA1234567890ABCDEF"\n'
        'api_key = "super_real_secret_value_99"\n'
        'password = "changeme12345"\n'
        'short_pw = "123"\n',
        encoding="utf-8",
    )
    findings, _ = scan_python_source(tmp_path)
    py005 = [f for f in findings if f.rule_id == "DG-PY-005"]
    assert len(py005) == 2
    assert py005[0].severity == "HIGH" and py005[0].confidence == "HIGH"
    assert py005[1].severity == "MEDIUM" and py005[1].confidence == "MEDIUM"


def test_dg_py_006_insecure_tls_positive_and_negative(tmp_path: Path) -> None:
    (tmp_path / "tls.py").write_text(
        "import ssl\n"
        "import requests\n"
        "requests.get('https://example.com', verify=False)\n"
        "requests.get('https://example.com', verify=True)\n"
        "ctx = ssl._create_unverified_context()\n"
        "ctx.verify_mode = ssl.CERT_NONE\n",
        encoding="utf-8",
    )
    findings, _ = scan_python_source(tmp_path)
    py006 = [f for f in findings if f.rule_id == "DG-PY-006"]
    assert len(py006) == 3
    assert all(f.severity == "HIGH" for f in py006)


def test_dg_py_007_unsafe_yaml_positive_and_negative(tmp_path: Path) -> None:
    (tmp_path / "cfg.py").write_text(
        "import yaml\n"
        "yaml.load(raw)\n"
        "yaml.unsafe_load(raw)\n"
        "yaml.safe_load(raw)\n"
        "yaml.load(raw, Loader=yaml.SafeLoader)\n",
        encoding="utf-8",
    )
    findings, _ = scan_python_source(tmp_path)
    py007 = [f for f in findings if f.rule_id == "DG-PY-007"]
    assert len(py007) == 2


def test_dg_py_008_weak_crypto_positive_and_negative(tmp_path: Path) -> None:
    (tmp_path / "crypto.py").write_text(
        "import hashlib\n"
        "hashlib.md5(b'data')\n"
        "hashlib.new('sha1', b'data')\n"
        "hashlib.md5(b'data', usedforsecurity=False)\n"
        "hashlib.sha256(b'data')\n",
        encoding="utf-8",
    )
    findings, _ = scan_python_source(tmp_path)
    py008 = [f for f in findings if f.rule_id == "DG-PY-008"]
    assert len(py008) == 2
    assert all(f.severity == "MEDIUM" and f.confidence == "MEDIUM" for f in py008)


def test_dg_py_009_unsafe_temp_files(tmp_path: Path) -> None:
    (tmp_path / "tmp_use.py").write_text(
        "import tempfile\n"
        "p = tempfile.mktemp()\n"
        "f = open('/tmp/hardcoded.txt', 'w')\n"
        "g = tempfile.NamedTemporaryFile()\n",
        encoding="utf-8",
    )
    findings, _ = scan_python_source(tmp_path)
    py009 = [f for f in findings if f.rule_id == "DG-PY-009"]
    assert len(py009) == 2
    assert {f.confidence for f in py009} == {"HIGH", "LOW"}


def test_dg_py_010_risky_deserialization(tmp_path: Path) -> None:
    (tmp_path / "deser.py").write_text(
        "import marshal, shelve, dill, jsonpickle\n"
        "marshal.loads(b'x')\n"
        "shelve.open('db')\n"
        "dill.loads(b'x')\n"
        "jsonpickle.decode('{}')\n",
        encoding="utf-8",
    )
    findings, _ = scan_python_source(tmp_path)
    py010 = [f for f in findings if f.rule_id == "DG-PY-010"]
    assert len(py010) == 4


def test_exclude_patterns_skip_matching_files(tmp_path: Path) -> None:
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_bad.py").write_text("eval(x)\n", encoding="utf-8")
    (tmp_path / "app.py").write_text("x = 1\n", encoding="utf-8")
    findings, _ = scan_python_source(tmp_path, exclude_patterns=["tests/**"])
    assert findings == []
