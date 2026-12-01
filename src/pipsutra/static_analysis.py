from __future__ import annotations

import ast
import fnmatch
import re
from pathlib import Path
from typing import Literal

from pipsutra.models import StaticFinding

_EXCLUDED = {
    ".git",
    ".venv",
    "venv",
    "__pycache__",
    "site-packages",
    "node_modules",
    ".tox",
}

STATIC_RULES: dict[str, dict[str, str]] = {
    "DG-PY-001": {
        "title": "Dynamic code execution",
        "severity": "HIGH",
        "description": "Use of eval() or exec() executes dynamically supplied code.",
    },
    "DG-PY-002": {
        "title": "OS command execution",
        "severity": "MEDIUM",
        "description": "os.system() invokes a command through a shell.",
    },
    "DG-PY-003": {
        "title": "Subprocess with shell=True",
        "severity": "HIGH",
        "description": "A subprocess call enables shell interpretation.",
    },
    "DG-PY-004": {
        "title": "Unsafe pickle deserialization",
        "severity": "HIGH",
        "description": (
            "pickle.loads() can execute code while deserializing untrusted data."
        ),
    },
    "DG-PY-005": {
        "title": "Hardcoded secret or API key",
        "severity": "HIGH",
        "description": (
            "String literal resembles a hardcoded secret, token, or credential."
        ),
    },
    "DG-PY-006": {
        "title": "Insecure TLS verification",
        "severity": "HIGH",
        "description": "TLS certificate verification is disabled.",
    },
    "DG-PY-007": {
        "title": "Unsafe YAML loading",
        "severity": "HIGH",
        "description": (
            "yaml.load() without SafeLoader can execute arbitrary Python objects."
        ),
    },
    "DG-PY-008": {
        "title": "Weak cryptographic hash algorithm",
        "severity": "MEDIUM",
        "description": (
            "MD5 or SHA-1 is cryptographically weak for security-sensitive uses."
        ),
    },
    "DG-PY-009": {
        "title": "Potentially unsafe temporary-file usage",
        "severity": "MEDIUM",
        "description": (
            "Temporary file creation may be vulnerable to race conditions "
            "or predictability."
        ),
    },
    "DG-PY-010": {
        "title": "Risky deserialization pattern",
        "severity": "HIGH",
        "description": (
            "Deserialization function may execute arbitrary code on untrusted input."
        ),
    },
}

_HIGH_CONFIDENCE_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"ghp_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"sk-[A-Za-z0-9]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{35}"),
    re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"),
)

_SENSITIVE_VAR_NAMES = {
    "password",
    "passwd",
    "secret",
    "secret_key",
    "api_key",
    "apikey",
    "access_token",
    "auth_token",
    "private_key",
    "client_secret",
}

_PLACEHOLDER_PREFIXES = (
    "changeme",
    "example",
    "placeholder",
    "dummy",
    "test",
    "xxx",
    "your_",
    "<",
    "${",
    "replace_",
)

_SAFE_YAML_LOADERS = {"SafeLoader", "CSafeLoader", "BaseLoader", "CBaseLoader"}


def _is_placeholder(value: str) -> bool:
    lowered = value.strip().lower()
    if len(lowered) < 8:
        return True
    if any(lowered.startswith(prefix) for prefix in _PLACEHOLDER_PREFIXES):
        return True
    if len(set(lowered)) <= 2:
        return True
    return False


class _RuleVisitor(ast.NodeVisitor):
    source: str
    syntax_error: str | None = None

    def __init__(self, relative_path: str) -> None:
        self.relative_path = relative_path
        self.findings: list[StaticFinding] = []
        self.os_modules: set[str] = set()
        self.os_system_names: set[str] = set()
        self.subprocess_modules: set[str] = set()
        self.subprocess_methods = {
            "Popen",
            "run",
            "call",
            "check_call",
            "check_output",
        }
        self.subprocess_names: set[str] = set()
        self.pickle_modules: set[str] = set()
        self.pickle_loads_names: set[str] = set()
        self.pickle_load_names: set[str] = set()
        self.yaml_modules: set[str] = set()
        self.yaml_load_names: set[str] = set()
        self.yaml_unsafe_names: set[str] = set()
        self.hashlib_modules: set[str] = set()
        self.hashlib_weak_names: set[str] = set()
        self.tempfile_modules: set[str] = set()
        self.mktemp_names: set[str] = set()
        self.ssl_modules: set[str] = set()
        self.risky_deser_modules: dict[str, set[str]] = {
            "marshal": set(),
            "shelve": set(),
            "dill": set(),
            "cloudpickle": set(),
            "jsonpickle": set(),
        }
        self.risky_deser_funcs: set[str] = set()

    def _add(
        self,
        node: ast.AST,
        rule_id: str,
        title: str,
        severity: Literal["LOW", "MEDIUM", "HIGH"],
        confidence: Literal["LOW", "MEDIUM", "HIGH"],
        message: str,
        recommendation: str,
    ) -> None:
        segment = ast.get_source_segment(self.source, node) or node.__class__.__name__
        line_number = getattr(node, "lineno", 1)  # noqa: B009
        col_offset = getattr(node, "col_offset", None)
        column = int(col_offset) + 1 if isinstance(col_offset, int) else None
        self.findings.append(
            StaticFinding(
                rule_id=rule_id,
                title=title,
                severity=severity,
                confidence=confidence,
                message=message,
                file=self.relative_path,
                line=line_number,
                column=column,
                evidence=segment[:240],
                recommendation=recommendation,
            )
        )

    def scan(self, source: str) -> list[StaticFinding]:
        self.source = source
        try:
            tree = ast.parse(source, filename=self.relative_path)
        except SyntaxError as exc:
            self.syntax_error = f"SyntaxError at line {exc.lineno or 1}: {exc.msg}"
            return []
        self._collect_import_aliases(tree)
        self.visit(tree)
        return self.findings

    def _collect_import_aliases(self, tree: ast.Module) -> None:
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    local = alias.asname or alias.name
                    if alias.name == "os":
                        self.os_modules.add(local)
                    elif alias.name == "subprocess":
                        self.subprocess_modules.add(local)
                    elif alias.name == "pickle":
                        self.pickle_modules.add(local)
                    elif alias.name == "yaml":
                        self.yaml_modules.add(local)
                    elif alias.name == "hashlib":
                        self.hashlib_modules.add(local)
                    elif alias.name == "tempfile":
                        self.tempfile_modules.add(local)
                    elif alias.name == "ssl":
                        self.ssl_modules.add(local)
                    elif alias.name in self.risky_deser_modules:
                        self.risky_deser_modules[alias.name].add(local)
            elif isinstance(node, ast.ImportFrom):
                mod = node.module
                if mod == "os":
                    for alias in node.names:
                        if alias.name == "system":
                            self.os_system_names.add(alias.asname or alias.name)
                elif mod == "subprocess":
                    for alias in node.names:
                        if alias.name in self.subprocess_methods:
                            self.subprocess_names.add(alias.asname or alias.name)
                elif mod == "pickle":
                    for alias in node.names:
                        if alias.name == "loads":
                            self.pickle_loads_names.add(alias.asname or alias.name)
                        elif alias.name == "load":
                            self.pickle_load_names.add(alias.asname or alias.name)
                elif mod == "yaml":
                    for alias in node.names:
                        if alias.name == "load":
                            self.yaml_load_names.add(alias.asname or alias.name)
                        elif alias.name in {"unsafe_load", "full_load"}:
                            self.yaml_unsafe_names.add(alias.asname or alias.name)
                elif mod == "hashlib":
                    for alias in node.names:
                        if alias.name in {"md5", "sha1"}:
                            self.hashlib_weak_names.add(alias.asname or alias.name)
                elif mod == "tempfile":
                    for alias in node.names:
                        if alias.name == "mktemp":
                            self.mktemp_names.add(alias.asname or alias.name)
                elif mod in {"marshal", "dill", "cloudpickle"}:
                    for alias in node.names:
                        if alias.name in {"load", "loads"}:
                            self.risky_deser_funcs.add(alias.asname or alias.name)
                elif mod == "shelve":
                    for alias in node.names:
                        if alias.name == "open":
                            self.risky_deser_funcs.add(alias.asname or alias.name)
                elif mod == "jsonpickle":
                    for alias in node.names:
                        if alias.name == "decode":
                            self.risky_deser_funcs.add(alias.asname or alias.name)

    def _check_secret_string(
        self, node: ast.AST, target_name: str | None, value: str
    ) -> None:
        if any(pattern.search(value) for pattern in _HIGH_CONFIDENCE_SECRET_PATTERNS):
            self._add(
                node,
                "DG-PY-005",
                "Hardcoded secret or API key",
                "HIGH",
                "HIGH",
                "String literal matches a known secret or private-key pattern.",
                "Move credentials to environment variables or a secret manager.",
            )
            return
        if target_name and target_name.lower() in _SENSITIVE_VAR_NAMES:
            if not _is_placeholder(value):
                self._add(
                    node,
                    "DG-PY-005",
                    "Hardcoded secret or API key",
                    "MEDIUM",
                    "MEDIUM",
                    f"Sensitive variable '{target_name}' is assigned a "
                    "hardcoded string.",
                    "Load secrets from environment variables or a secret manager; "
                    "verify this is not a test fixture.",
                )

    def visit_Assign(self, node: ast.Assign) -> None:
        if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            target_name: str | None = None
            if len(node.targets) == 1:
                t = node.targets[0]
                if isinstance(t, ast.Name):
                    target_name = t.id
                elif isinstance(t, ast.Attribute):
                    target_name = t.attr
            self._check_secret_string(node, target_name, node.value.value)
        # Check ctx.verify_mode = ssl.CERT_NONE
        if (
            isinstance(node.value, ast.Attribute)
            and node.value.attr == "CERT_NONE"
            and isinstance(node.value.value, ast.Name)
            and node.value.value.id in self.ssl_modules
        ):
            self._add(
                node,
                "DG-PY-006",
                "Insecure TLS verification",
                "HIGH",
                "HIGH",
                "SSL verify_mode is set to ssl.CERT_NONE, disabling "
                "certificate checks.",
                "Use ssl.CERT_REQUIRED with a trusted CA bundle.",
            )
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            target_name: str | None = None
            if isinstance(node.target, ast.Name):
                target_name = node.target.id
            elif isinstance(node.target, ast.Attribute):
                target_name = node.target.attr
            self._check_secret_string(node, target_name, node.value.value)
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        func = node.func
        name = (
            func.id
            if isinstance(func, ast.Name)
            else func.attr
            if isinstance(func, ast.Attribute)
            else ""
        )

        # DG-PY-001: eval / exec
        if name in {"eval", "exec"}:
            self._add(
                node,
                "DG-PY-001",
                "Dynamic code execution",
                "HIGH",
                "HIGH",
                f"Use of {name}() executes dynamically supplied code.",
                "Avoid dynamic execution; use a constrained parser "
                "or explicit dispatch.",
            )

        # DG-PY-002: os.system
        is_os_system = (
            isinstance(func, ast.Attribute)
            and func.attr == "system"
            and isinstance(func.value, ast.Name)
            and func.value.id in self.os_modules
        ) or (isinstance(func, ast.Name) and func.id in self.os_system_names)
        if is_os_system:
            self._add(
                node,
                "DG-PY-002",
                "OS command execution",
                "MEDIUM",
                "MEDIUM",
                "os.system() invokes a command through a shell.",
                "Prefer subprocess.run with an argument list and shell=False.",
            )

        # DG-PY-003: subprocess(..., shell=True)
        is_subprocess_call = (
            isinstance(func, ast.Attribute)
            and func.attr in self.subprocess_methods
            and isinstance(func.value, ast.Name)
            and func.value.id in self.subprocess_modules
        ) or (isinstance(func, ast.Name) and func.id in self.subprocess_names)
        if is_subprocess_call:
            shell_true = any(
                keyword.arg == "shell"
                and isinstance(keyword.value, ast.Constant)
                and keyword.value.value is True
                for keyword in node.keywords
            )
            if shell_true:
                self._add(
                    node,
                    "DG-PY-003",
                    "Subprocess with shell=True",
                    "HIGH",
                    "HIGH",
                    "A subprocess call enables shell interpretation.",
                    "Pass an argument list and set shell=False; "
                    "validate untrusted input.",
                )

        # DG-PY-004: pickle.loads
        is_pickle_loads = (
            isinstance(func, ast.Attribute)
            and func.attr == "loads"
            and isinstance(func.value, ast.Name)
            and func.value.id in self.pickle_modules
        ) or (isinstance(func, ast.Name) and func.id in self.pickle_loads_names)
        if is_pickle_loads:
            self._add(
                node,
                "DG-PY-004",
                "Unsafe pickle deserialization",
                "HIGH",
                "HIGH",
                "pickle.loads() can execute code while deserializing untrusted data.",
                "Never unpickle untrusted data; use a non-executable data format.",
            )

        # DG-PY-006: Insecure TLS verification
        verify_false = any(
            kw.arg == "verify"
            and isinstance(kw.value, ast.Constant)
            and kw.value.value is False
            for kw in node.keywords
        )
        if verify_false:
            receiver = (
                func.value.id
                if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name)
                else ""
            )
            conf: Literal["LOW", "MEDIUM", "HIGH"] = (
                "HIGH" if receiver in {"requests", "httpx", "session"} else "MEDIUM"
            )
            self._add(
                node,
                "DG-PY-006",
                "Insecure TLS verification",
                "HIGH",
                conf,
                "TLS certificate verification is disabled with verify=False.",
                "Remove verify=False or pass a custom CA bundle path instead.",
            )
        is_unverified_ssl = (
            isinstance(func, ast.Attribute)
            and func.attr == "_create_unverified_context"
            and isinstance(func.value, ast.Name)
            and func.value.id in self.ssl_modules
        )
        if is_unverified_ssl:
            self._add(
                node,
                "DG-PY-006",
                "Insecure TLS verification",
                "HIGH",
                "HIGH",
                "ssl._create_unverified_context() disables TLS certificate validation.",
                "Use ssl.create_default_context() instead.",
            )

        # DG-PY-007: Unsafe YAML loading
        is_yaml_load = (
            isinstance(func, ast.Attribute)
            and func.attr == "load"
            and isinstance(func.value, ast.Name)
            and func.value.id in self.yaml_modules
        ) or (isinstance(func, ast.Name) and func.id in self.yaml_load_names)
        is_yaml_unsafe = (
            isinstance(func, ast.Attribute)
            and func.attr in {"unsafe_load", "full_load"}
            and isinstance(func.value, ast.Name)
            and func.value.id in self.yaml_modules
        ) or (isinstance(func, ast.Name) and func.id in self.yaml_unsafe_names)
        if is_yaml_unsafe:
            self._add(
                node,
                "DG-PY-007",
                "Unsafe YAML loading",
                "HIGH",
                "HIGH",
                f"yaml.{name}() can construct arbitrary objects from untrusted YAML.",
                "Use yaml.safe_load() or yaml.SafeLoader instead.",
            )
        elif is_yaml_load:
            loader_kw = next((kw for kw in node.keywords if kw.arg == "Loader"), None)
            loader_safe = False
            if loader_kw is not None:
                loader_name = (
                    loader_kw.value.id
                    if isinstance(loader_kw.value, ast.Name)
                    else loader_kw.value.attr
                    if isinstance(loader_kw.value, ast.Attribute)
                    else ""
                )
                loader_safe = loader_name in _SAFE_YAML_LOADERS
            if not loader_safe:
                self._add(
                    node,
                    "DG-PY-007",
                    "Unsafe YAML loading",
                    "HIGH",
                    "HIGH",
                    "yaml.load() without SafeLoader can execute arbitrary "
                    "Python objects.",
                    "Use yaml.safe_load() or pass Loader=yaml.SafeLoader.",
                )

        # DG-PY-008: Weak cryptographic algorithms (MD5 / SHA1)
        usedforsecurity_false = any(
            kw.arg == "usedforsecurity"
            and isinstance(kw.value, ast.Constant)
            and kw.value.value is False
            for kw in node.keywords
        )
        is_weak_hash_call = (
            isinstance(func, ast.Attribute)
            and func.attr in {"md5", "sha1"}
            and isinstance(func.value, ast.Name)
            and func.value.id in self.hashlib_modules
        ) or (isinstance(func, ast.Name) and func.id in self.hashlib_weak_names)
        is_weak_hashlib_new = (
            isinstance(func, ast.Attribute)
            and func.attr == "new"
            and isinstance(func.value, ast.Name)
            and func.value.id in self.hashlib_modules
            and bool(node.args)
            and isinstance(node.args[0], ast.Constant)
            and isinstance(node.args[0].value, str)
            and node.args[0].value.lower() in {"md5", "sha1"}
        )
        if (is_weak_hash_call or is_weak_hashlib_new) and not usedforsecurity_false:
            self._add(
                node,
                "DG-PY-008",
                "Weak cryptographic hash algorithm",
                "MEDIUM",
                "MEDIUM",
                "MD5 and SHA-1 are collision-weak for security-sensitive hashing.",
                "Use SHA-256+ (or pass usedforsecurity=False for "
                "non-security checksums).",
            )

        # DG-PY-009: Unsafe temporary-file usage
        is_mktemp = (
            isinstance(func, ast.Attribute)
            and func.attr == "mktemp"
            and isinstance(func.value, ast.Name)
            and func.value.id in self.tempfile_modules
        ) or (isinstance(func, ast.Name) and func.id in self.mktemp_names)
        if is_mktemp:
            self._add(
                node,
                "DG-PY-009",
                "Potentially unsafe temporary-file usage",
                "MEDIUM",
                "HIGH",
                "tempfile.mktemp() is vulnerable to race conditions (TOCTOU).",
                "Use tempfile.NamedTemporaryFile or "
                "tempfile.TemporaryDirectory instead.",
            )
        elif (
            isinstance(func, ast.Name)
            and func.id == "open"
            and node.args
            and isinstance(node.args[0], ast.Constant)
            and isinstance(node.args[0].value, str)
            and node.args[0].value.startswith(("/tmp/", "/var/tmp/"))
        ):
            self._add(
                node,
                "DG-PY-009",
                "Potentially unsafe temporary-file usage",
                "MEDIUM",
                "LOW",
                "Opening a hardcoded path in /tmp/ or /var/tmp/ may be predictable.",
                "Use the tempfile module to create secure temporary files.",
            )

        # DG-PY-010: Risky deserialization patterns
        is_pickle_load = (
            isinstance(func, ast.Attribute)
            and func.attr == "load"
            and isinstance(func.value, ast.Name)
            and func.value.id in self.pickle_modules
        ) or (isinstance(func, ast.Name) and func.id in self.pickle_load_names)
        is_other_deser = (
            isinstance(func, ast.Attribute)
            and isinstance(func.value, ast.Name)
            and (
                (
                    func.value.id in self.risky_deser_modules["marshal"]
                    and func.attr in {"load", "loads"}
                )
                or (
                    func.value.id in self.risky_deser_modules["dill"]
                    and func.attr in {"load", "loads"}
                )
                or (
                    func.value.id in self.risky_deser_modules["cloudpickle"]
                    and func.attr in {"load", "loads"}
                )
                or (
                    func.value.id in self.risky_deser_modules["shelve"]
                    and func.attr == "open"
                )
                or (
                    func.value.id in self.risky_deser_modules["jsonpickle"]
                    and func.attr == "decode"
                )
            )
        ) or (isinstance(func, ast.Name) and func.id in self.risky_deser_funcs)
        if is_pickle_load or is_other_deser:
            self._add(
                node,
                "DG-PY-010",
                "Risky deserialization pattern",
                "HIGH",
                "HIGH",
                f"Call to {name}() can execute arbitrary code on untrusted input.",
                "Avoid deserializing untrusted payloads with "
                "pickle/marshal/dill/shelve; "
                "use JSON or another non-executable format.",
            )

        self.generic_visit(node)


def _matches_exclude(relative: Path, patterns: list[str]) -> bool:
    rel_posix = relative.as_posix()
    for pattern in patterns:
        if fnmatch.fnmatch(rel_posix, pattern) or any(
            fnmatch.fnmatch(part, pattern) for part in relative.parts
        ):
            return True
    return False


def scan_python_source(
    project_path: str | Path,
    *,
    exclude_patterns: list[str] | None = None,
) -> tuple[list[StaticFinding], list[str]]:
    root = Path(project_path).expanduser().resolve()
    findings: list[StaticFinding] = []
    warnings: list[str] = []
    files = 0
    extra_excludes = exclude_patterns or []
    for path in root.rglob("*.py"):
        relative = path.relative_to(root)
        if any(part in _EXCLUDED for part in relative.parts):
            continue
        if extra_excludes and _matches_exclude(relative, extra_excludes):
            continue
        files += 1
        try:
            source = path.read_text(encoding="utf-8")
        except (OSError, UnicodeError) as exc:
            warnings.append(f"Could not read {relative}: {type(exc).__name__}")
            continue
        visitor = _RuleVisitor(relative.as_posix())
        findings.extend(visitor.scan(source))
        if visitor.syntax_error:
            warnings.append(f"Could not parse {relative}: {visitor.syntax_error}")
    if files == 0:
        warnings.append("No Python source files found for static analysis.")
    return (
        sorted(findings, key=lambda item: (item.file, item.line, item.rule_id)),
        warnings,
    )
