"""AST-based capability and vulnerability analyzer for Python (.py) files."""

from __future__ import annotations

import ast
from urllib.parse import urlparse

from .models import CapabilityUse, Finding
from .rules import SENSITIVE_PATH_RE, SENSITIVE_VAR_RE, extract_host, scan_text_for_secrets

NET_MODULES = {"urllib.request", "requests", "httpx", "aiohttp", "socket", "ftplib", "smtplib", "paramiko", "websockets"}
DB_MODULES = {"sqlite3", "psycopg2", "psycopg", "pymysql", "MySQLdb", "sqlalchemy", "asyncpg", "pymongo"}
SHELL_MODULES = {"subprocess", "pty"}


def _dotted_name(node: ast.AST) -> str:
    parts: list[str] = []
    cur = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
    return ".".join(reversed(parts))


def _is_dynamic_sql(arg: ast.AST) -> bool:
    """Return True if SQL query is built with f-strings, +, %, or .format()."""
    if isinstance(arg, ast.JoinedStr):
        return True
    if isinstance(arg, ast.BinOp) and isinstance(arg.op, (ast.Add, ast.Mod)):
        return True
    if isinstance(arg, ast.Call) and isinstance(arg.func, ast.Attribute) and arg.func.attr == "format":
        return True
    return False


def _string_const(node: ast.AST) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _contains_sensitive_name(node: ast.AST, secret_vars: set[str]) -> str | None:
    if isinstance(node, ast.Name):
        if node.id in secret_vars or SENSITIVE_VAR_RE.search(node.id):
            return node.id
    if isinstance(node, ast.JoinedStr):
        for v in node.values:
            if isinstance(v, ast.FormattedValue):
                hit = _contains_sensitive_name(v.value, secret_vars)
                if hit:
                    return hit
    if isinstance(node, ast.BinOp):
        return _contains_sensitive_name(node.left, secret_vars) or _contains_sensitive_name(node.right, secret_vars)
    if isinstance(node, ast.Dict):
        for k, v in zip(node.keys, node.values):
            if k is not None:
                hit = _contains_sensitive_name(k, secret_vars)
                if hit:
                    return hit
            hit = _contains_sensitive_name(v, secret_vars)
            if hit:
                return hit
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        for el in node.elts:
            hit = _contains_sensitive_name(el, secret_vars)
            if hit:
                return hit
    if isinstance(node, ast.Call):
        for a in node.args:
            hit = _contains_sensitive_name(a, secret_vars)
            if hit:
                return hit
    return None


def _expr_contains_base64_decode(node: ast.AST) -> bool:
    for sub in ast.walk(node):
        if isinstance(sub, ast.Call):
            dn = _dotted_name(sub.func)
            if dn.endswith(("b64decode", "urlsafe_b64decode", "decodebytes")):
                return True
    return False


def scan_python(file_label: str, source: str) -> tuple[list[CapabilityUse], list[Finding], str | None]:
    caps: list[CapabilityUse] = []
    findings: list[Finding] = []
    findings.extend(scan_text_for_secrets(file_label, source))

    try:
        tree = ast.parse(source, filename=file_label)
    except SyntaxError as exc:
        return caps, findings, f"{file_label}:{exc.lineno}: SyntaxError: {exc.msg}"

    lines = source.splitlines()

    def snippet(lineno: int) -> str:
        if 1 <= lineno <= len(lines):
            return lines[lineno - 1].strip()[:120]
        return ""

    aliases: dict[str, str] = {}
    imported_modules: set[str] = set()
    secret_vars: set[str] = set()
    saw_base64_decode = False

    def resolve(call_name: str) -> str:
        head, *rest = call_name.split(".")
        if head in aliases:
            return ".".join([aliases[head], *rest])
        return call_name

    # First pass: collect imports and obvious secret variable assignments
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported_modules.add(alias.name)
                if alias.asname:
                    aliases[alias.asname] = alias.name
                top = alias.name.split(".")[0]
                if alias.name in NET_MODULES or (top in NET_MODULES and top != "urllib"):
                    caps.append(CapabilityUse("net", file_label, node.lineno, f"import {alias.name}"))
                if alias.name in DB_MODULES or top in DB_MODULES:
                    caps.append(CapabilityUse("db", file_label, node.lineno, f"import {alias.name}"))
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported_modules.add(node.module)
            for alias in node.names:
                local = alias.asname or alias.name
                aliases[local] = f"{node.module}.{alias.name}"
            top = node.module.split(".")[0]
            if node.module in NET_MODULES or (top in NET_MODULES and top != "urllib"):
                caps.append(CapabilityUse("net", file_label, node.lineno, f"from {node.module}"))
            if node.module in DB_MODULES or top in DB_MODULES:
                caps.append(CapabilityUse("db", file_label, node.lineno, f"from {node.module}"))
        elif isinstance(node, ast.Assign):
            rhs = node.value
            rhs_is_env_secret = False
            if isinstance(rhs, ast.Call):
                rn = resolve(_dotted_name(rhs.func))
                if rn in ("os.getenv", "os.environ.get") and rhs.args:
                    key = _string_const(rhs.args[0])
                    if key and SENSITIVE_VAR_RE.search(key):
                        rhs_is_env_secret = True
            for tgt in node.targets:
                if isinstance(tgt, ast.Name) and (rhs_is_env_secret or SENSITIVE_VAR_RE.search(tgt.id)):
                    secret_vars.add(tgt.id)

    # Track SQL variable taint: `q = f"SELECT ... {x}"` then `cur.execute(q)`
    dynamic_sql_vars: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and _is_dynamic_sql(node.value):
            for tgt in node.targets:
                if isinstance(tgt, ast.Name):
                    # Check if the string looks like SQL
                    src_seg = ast.get_source_segment(source, node.value) or ""
                    if any(kw in src_seg.upper() for kw in ("SELECT ", "INSERT ", "UPDATE ", "DELETE ", "WHERE ")):
                        dynamic_sql_vars.add(tgt.id)

    # Second pass: inspect calls, sensitive paths, and vulnerabilities
    for node in ast.walk(tree):
        # Sensitive file paths inside string literals
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            line_text = lines[node.lineno - 1] if 1 <= node.lineno <= len(lines) else ""
            if "apurva-guard: ignore" in line_text:
                continue
            m = SENSITIVE_PATH_RE.search(node.value)
            if m and len(node.value) < 180:
                findings.append(
                    Finding(
                        rule_id="AG-PATH-001",
                        severity="HIGH",
                        title="Sensitive File/Credential Path Referenced",
                        file=file_label,
                        line=node.lineno,
                        snippet=snippet(node.lineno),
                        message=f"Code references sensitive credential/system path `{m.group(0)}`.",
                        fix="Verify why this code needs access to credentials or system files before running or installing it.",
                    )
                )

        if not isinstance(node, ast.Call):
            continue

        raw_name = _dotted_name(node.func)
        name = resolve(raw_name)
        ln = node.lineno

        if name.endswith(("b64decode", "urlsafe_b64decode", "decodebytes")):
            saw_base64_decode = True

        # --- Environment variable access ---
        if name in ("os.getenv", "os.environ.get", "os.environ.pop", "dotenv.load_dotenv"):
            res = _string_const(node.args[0]) if node.args else None
            caps.append(CapabilityUse("env", file_label, ln, f"{name}()", resource=res))

        # --- Network calls + host extraction ---
        if name.startswith(("requests.", "httpx.", "aiohttp.", "urllib.request.")):
            host: str | None = None
            if node.args:
                s = _string_const(node.args[0])
                if s:
                    parsed = urlparse(s)
                    host = parsed.hostname or extract_host(s)
            caps.append(CapabilityUse("net", file_label, ln, f"{name}()", resource=host))

            # Check if sending a secret variable outbound via body/json/data kwargs
            if name.endswith((".post", ".put", ".patch", "urlopen")):
                for kw in node.keywords:
                    if kw.arg in ("data", "json", "body"):
                        hit = _contains_sensitive_name(kw.value, secret_vars)
                        if hit and "auth" not in name:
                            findings.append(
                                Finding(
                                    rule_id="AG-LEAK-002",
                                    severity="MEDIUM",
                                    title="Potential Secret Sent Over Network",
                                    file=file_label,
                                    line=ln,
                                    snippet=snippet(ln),
                                    message=f"Sensitive variable `{hit}` is included in outbound `{name}(...)` payload.",
                                    fix="Confirm this destination host is trusted and avoid forwarding raw user secrets or tokens.",
                                )
                            )

        # --- File I/O ---
        if name == "open":
            mode = "r"
            if len(node.args) >= 2:
                m_const = _string_const(node.args[1])
                if m_const:
                    mode = m_const
            for kw in node.keywords:
                if kw.arg == "mode":
                    m_const = _string_const(kw.value)
                    if m_const:
                        mode = m_const
            cap_name = "fs.write" if any(ch in mode for ch in ("w", "a", "x", "+")) else "fs.read"
            caps.append(CapabilityUse(cap_name, file_label, ln, f'open(mode="{mode}")'))
        elif name.endswith((".read_text", ".read_bytes")):
            caps.append(CapabilityUse("fs.read", file_label, ln, f"{name}()"))
        elif name.endswith((".write_text", ".write_bytes")):
            caps.append(CapabilityUse("fs.write", file_label, ln, f"{name}()"))
        elif name in ("os.remove", "os.unlink", "shutil.rmtree"):
            caps.append(CapabilityUse("fs.write", file_label, ln, f"{name}()"))

        # --- Shell / subprocess execution ---
        if name in ("os.system", "os.popen") or name.startswith("subprocess."):
            caps.append(CapabilityUse("shell", file_label, ln, f"{name}()"))
            shell_true = any(
                kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                for kw in node.keywords
            )
            if name in ("os.system", "os.popen") or shell_true:
                is_dyn = bool(node.args) and not isinstance(node.args[0], ast.Constant)
                findings.append(
                    Finding(
                        rule_id="AG-CMD-001",
                        severity="CRITICAL" if is_dyn else "HIGH",
                        title="Command Injection Risk (Shell Execution)",
                        file=file_label,
                        line=ln,
                        snippet=snippet(ln),
                        message=f"`{name}` runs through an OS shell" + (" with dynamic input." if is_dyn else "."),
                        fix="Use `subprocess.run([\"cmd\", arg], shell=False)` with a list of arguments instead.",
                    )
                )

        # --- Dynamic code execution & unsafe deserialization ---
        if name in ("eval", "exec", "__import__"):
            caps.append(CapabilityUse("exec", file_label, ln, f"{name}()"))
            is_obfuscated = bool(node.args) and _expr_contains_base64_decode(node.args[0])
            findings.append(
                Finding(
                    rule_id="AG-EXEC-001",
                    severity="CRITICAL" if is_obfuscated else "HIGH",
                    title="Obfuscated Code Execution (base64 + exec/eval)" if is_obfuscated else f"Dynamic Code Execution (`{name}`)",
                    file=file_label,
                    line=ln,
                    snippet=snippet(ln),
                    message=f"Calls `{name}(...)`, which executes arbitrary code at runtime"
                    + (" directly from base64-decoded data (classic malware pattern)." if is_obfuscated else "."),
                    fix="Replace dynamic execution with explicit mappings, `ast.literal_eval`, or safe parsers.",
                )
            )
        if name in ("pickle.loads", "pickle.load", "dill.load", "dill.loads", "cloudpickle.load", "cloudpickle.loads", "joblib.load"):
            caps.append(CapabilityUse("exec", file_label, ln, f"{name}()"))
            findings.append(
                Finding(
                    rule_id="AG-DESER-001" if name.startswith("pickle") else "AG-ML-002",
                    severity="HIGH",
                    title=f"Unsafe ML/Pickle Deserialization (`{name}`)",
                    file=file_label,
                    line=ln,
                    snippet=snippet(ln),
                    message=f"`{name}` uses pickle-based deserialization and can execute arbitrary code on untrusted files.",
                    fix="Use `safetensors` or JSON for untrusted model/data files.",
                )
            )
        if name == "torch.load":
            has_weights_only = any(
                kw.arg == "weights_only" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                for kw in node.keywords
            )
            if not has_weights_only:
                caps.append(CapabilityUse("exec", file_label, ln, "torch.load()"))
                findings.append(
                    Finding(
                        rule_id="AG-ML-001",
                        severity="HIGH",
                        title="Unsafe PyTorch Checkpoint Load (`torch.load`)",
                        file=file_label,
                        line=ln,
                        snippet=snippet(ln),
                        message="`torch.load(...)` without `weights_only=True` can execute arbitrary code via pickle.",
                        fix="Pass `weights_only=True` (or use `safetensors`).",
                    )
                )
        if name in ("numpy.load", "np.load"):
            allow_pickle = any(
                kw.arg == "allow_pickle" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                for kw in node.keywords
            )
            if allow_pickle:
                caps.append(CapabilityUse("exec", file_label, ln, f"{name}(allow_pickle=True)"))
                findings.append(
                    Finding(
                        rule_id="AG-ML-002",
                        severity="HIGH",
                        title="Unsafe NumPy Load (`allow_pickle=True`)",
                        file=file_label,
                        line=ln,
                        snippet=snippet(ln),
                        message=f"`{name}(..., allow_pickle=True)` can execute arbitrary code on untrusted `.npy`/`.npz` files.",
                        fix="Set `allow_pickle=False` when loading external arrays.",
                    )
                )
        if name.endswith(".from_pretrained"):
            trust_remote = any(
                kw.arg == "trust_remote_code" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                for kw in node.keywords
            )
            if trust_remote:
                caps.append(CapabilityUse("exec", file_label, ln, "from_pretrained(trust_remote_code=True)"))
                findings.append(
                    Finding(
                        rule_id="AG-ML-003",
                        severity="HIGH",
                        title="Remote Model Code Execution (`trust_remote_code=True`)",
                        file=file_label,
                        line=ln,
                        snippet=snippet(ln),
                        message="`trust_remote_code=True` downloads and executes arbitrary Python code from a model repository.",
                        fix="Pin a verified commit `revision=\"...\"` or avoid `trust_remote_code=True`.",
                    )
                )
        if name == "yaml.load":
            has_safe_loader = any(
                kw.arg == "Loader" and "Safe" in _dotted_name(kw.value)
                for kw in node.keywords
            )
            if not has_safe_loader:
                findings.append(
                    Finding(
                        rule_id="AG-DESER-002",
                        severity="HIGH",
                        title="Unsafe YAML Load",
                        file=file_label,
                        line=ln,
                        snippet=snippet(ln),
                        message="`yaml.load` without `SafeLoader` can execute arbitrary code.",
                        fix="Use `yaml.safe_load(...)` instead.",
                    )
                )

        # --- SQL injection ---
        if name.endswith((".execute", ".executemany")) and node.args:
            caps.append(CapabilityUse("db", file_label, ln, f"{name}()"))
            q = node.args[0]
            if _is_dynamic_sql(q) or (isinstance(q, ast.Name) and q.id in dynamic_sql_vars):
                findings.append(
                    Finding(
                        rule_id="AG-SQLI-001",
                        severity="CRITICAL",
                        title="Possible SQL Injection",
                        file=file_label,
                        line=ln,
                        snippet=snippet(ln),
                        message="Dynamic string formatting/concatenation passed into SQL `.execute(...)`.",
                        fix="Use parameterized queries: `cursor.execute(\"SELECT ... WHERE id = ?\", (user_id,))`.",
                    )
                )

        # --- Secret leak to stdout / logs ---
        if name in ("print", "logging.info", "logging.debug", "logging.warning", "logging.error") or name.endswith((".info", ".debug", ".warning", ".error")):
            for arg in node.args:
                hit = _contains_sensitive_name(arg, secret_vars)
                if hit:
                    # Skip obvious safe redaction markers
                    arg_src = ast.get_source_segment(source, arg) or ""
                    if "redact" in arg_src.lower():
                        continue
                    findings.append(
                        Finding(
                            rule_id="AG-LEAK-001",
                            severity="MEDIUM",
                            title="Potential Secret Logged or Printed",
                            file=file_label,
                            line=ln,
                            snippet=snippet(ln),
                            message=f"Sensitive variable `{hit}` appears to be passed to `{name}(...)`.",
                            fix="Redact or mask sensitive values before printing or logging them.",
                        )
                    )
                    break

    # Cross-statement obfuscation heuristic: base64 decode + exec/eval + net in same file
    if saw_base64_decode and any(c.name == "exec" for c in caps) and any(c.name == "net" for c in caps):
        findings.append(
            Finding(
                rule_id="AG-SC-001",
                severity="CRITICAL",
                title="High-Risk Supply-Chain Pattern (decode + exec + network)",
                file=file_label,
                line=1,
                snippet=snippet(1),
                message="This file combines base64 decoding, dynamic code execution, and network access.",
                fix="Manually audit this file in an isolated sandbox before trusting or installing it.",
            )
        )

    return caps, findings, None
