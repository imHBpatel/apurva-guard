"""Capability and security scanner for JavaScript/TypeScript and package.json files."""

from __future__ import annotations

import json
import re

from .models import CapabilityUse, Finding
from .rules import SENSITIVE_PATH_RE, extract_host, scan_text_for_secrets

_JS_FETCH_RE = re.compile(r"\b(?:fetch|axios\.(?:get|post|put|delete|patch))\s*\(\s*(['\"`])([^'\"`]+)\1")
_JS_HTTP_MOD_RE = re.compile(r"""(?:require\s*\(\s*['"](?:node:)?https?['"]\s*\)|from\s+['"](?:node:)?https?['"])""")
_JS_FS_READ_RE = re.compile(r"\b(?:fs\.)?readFile(?:Sync)?\s*\(")
_JS_FS_WRITE_RE = re.compile(r"\b(?:fs\.)?(?:writeFile|appendFile|unlink|rm)(?:Sync)?\s*\(")
_JS_SHELL_RE = re.compile(r"\b(?:child_process\.|execSync|exec|spawnSync|spawn)\s*\(")
_JS_ENV_RE = re.compile(r"\bprocess\.env(?:\.([A-Za-z_][A-Za-z0-9_]*)|\[['\"]([^'\"]+)['\"]\])?")
_JS_EVAL_RE = re.compile(r"\b(?:eval\s*\(|new\s+Function\s*\()")
_JS_SQLI_RE = re.compile(r"""\b(?:query|execute)\s*\(\s*`[^`]*(?:SELECT|INSERT|UPDATE|DELETE)[^`]*\$\{""", re.IGNORECASE)
_JS_XSS_RE = re.compile(r"\b(?:dangerouslySetInnerHTML|\.innerHTML\s*=)")
_JS_LOG_SECRET_RE = re.compile(r"\bconsole\.(?:log|info|warn|error)\s*\([^)]*(?:password|passwd|secret|api_?key|auth_?token|token)[^)]*\)", re.IGNORECASE)
_JS_OBFUSCATED_RE = re.compile(r"\bBuffer\.from\([^)]*,\s*['\"]base64['\"]\s*\)")

_RISKY_SCRIPT_RE = re.compile(r"(?:\bcurl\b|\bwget\b|\bnc\b|\bbash\s+-c\b|\bpowershell\b|\bnode\s+-e\b|\|\s*sh\b)", re.IGNORECASE)


def scan_js(file_label: str, source: str) -> tuple[list[CapabilityUse], list[Finding]]:
    caps: list[CapabilityUse] = []
    findings: list[Finding] = []
    findings.extend(scan_text_for_secrets(file_label, source))

    saw_b64 = False
    saw_eval = False

    for lineno, line in enumerate(source.splitlines(), start=1):
        stripped = line.strip()
        if stripped.startswith("//"):
            continue
        snip = stripped[:120]

        if m := _JS_FETCH_RE.search(line):
            host = extract_host(m.group(2))
            caps.append(CapabilityUse("net", file_label, lineno, "fetch/axios", resource=host))
        elif _JS_HTTP_MOD_RE.search(line):
            caps.append(CapabilityUse("net", file_label, lineno, "http/https module"))

        if _JS_FS_READ_RE.search(line):
            caps.append(CapabilityUse("fs.read", file_label, lineno, "fs read"))
        if _JS_FS_WRITE_RE.search(line):
            caps.append(CapabilityUse("fs.write", file_label, lineno, "fs write"))

        if _JS_SHELL_RE.search(line) and "require(" not in line:
            caps.append(CapabilityUse("shell", file_label, lineno, "child_process"))
            if "exec(" in line or "execSync(" in line:
                findings.append(
                    Finding(
                        rule_id="AG-CMD-002",
                        severity="HIGH",
                        title="Shell Execution in JS/TS",
                        file=file_label,
                        line=lineno,
                        snippet=snip,
                        message="Uses `exec` / `execSync`, which runs commands through a shell.",
                        fix="Prefer `execFile` / `spawn` with an argument array and `shell: false`.",
                    )
                )

        if m := _JS_ENV_RE.search(line):
            var_name = m.group(1) or m.group(2)
            caps.append(CapabilityUse("env", file_label, lineno, "process.env", resource=var_name))

        if _JS_EVAL_RE.search(line):
            saw_eval = True
            caps.append(CapabilityUse("exec", file_label, lineno, "eval / new Function"))
            findings.append(
                Finding(
                    rule_id="AG-EXEC-002",
                    severity="HIGH",
                    title="Dynamic Code Execution (`eval` / `Function`)",
                    file=file_label,
                    line=lineno,
                    snippet=snip,
                    message="Dynamic code execution lets untrusted input run arbitrary JS.",
                    fix="Replace with JSON parsing or explicit lookup tables.",
                )
            )

        if _JS_OBFUSCATED_RE.search(line):
            saw_b64 = True

        if _JS_SQLI_RE.search(line):
            caps.append(CapabilityUse("db", file_label, lineno, "SQL query"))
            findings.append(
                Finding(
                    rule_id="AG-SQLI-002",
                    severity="CRITICAL",
                    title="Possible SQL Injection (Template Literal)",
                    file=file_label,
                    line=lineno,
                    snippet=snip,
                    message="Interpolating variables directly into a SQL query string risks SQL injection.",
                    fix="Use parameterized queries (`$1`, `?`, or prepared statements).",
                )
            )

        if _JS_XSS_RE.search(line):
            findings.append(
                Finding(
                    rule_id="AG-XSS-001",
                    severity="HIGH",
                    title="Potential XSS Sink (`innerHTML` / `dangerouslySetInnerHTML`)",
                    file=file_label,
                    line=lineno,
                    snippet=snip,
                    message="Writing raw HTML strings can execute injected scripts.",
                    fix="Use `textContent` or sanitize HTML with DOMPurify before rendering.",
                )
            )

        if _JS_LOG_SECRET_RE.search(line) and "redact" not in line.lower():
            findings.append(
                Finding(
                    rule_id="AG-LEAK-003",
                    severity="MEDIUM",
                    title="Potential Secret Logged via `console.*`",
                    file=file_label,
                    line=lineno,
                    snippet=snip,
                    message="Logs appear to reference a password, token, or secret variable.",
                    fix="Mask or redact secrets before logging.",
                )
            )

        if pm := SENSITIVE_PATH_RE.search(line):
            findings.append(
                Finding(
                    rule_id="AG-PATH-001",
                    severity="HIGH",
                    title="Sensitive File/Credential Path Referenced",
                    file=file_label,
                    line=lineno,
                    snippet=snip,
                    message=f"Code references sensitive credential/system path `{pm.group(0)}`.",
                    fix="Verify why this code needs access to credentials or system files.",
                )
            )

    if saw_b64 and saw_eval:
        findings.append(
            Finding(
                rule_id="AG-SC-002",
                severity="CRITICAL",
                title="High-Risk Supply-Chain Pattern (base64 + eval)",
                file=file_label,
                line=1,
                snippet="(file-level)",
                message="File decodes base64 data and also calls `eval` / `new Function`.",
                fix="Inspect this file carefully in an isolated environment before trusting it.",
            )
        )

    return caps, findings


def scan_package_json(file_label: str, source: str) -> tuple[list[CapabilityUse], list[Finding], str | None]:
    caps: list[CapabilityUse] = []
    findings: list[Finding] = []
    try:
        data = json.loads(source)
    except json.JSONDecodeError as exc:
        return caps, findings, f"{file_label}: Invalid JSON: {exc}"

    scripts = data.get("scripts")
    if isinstance(scripts, dict):
        for hook in ("preinstall", "install", "postinstall", "prepare"):
            cmd = scripts.get(hook)
            if isinstance(cmd, str) and cmd.strip():
                caps.append(CapabilityUse("shell", file_label, 1, f"npm script '{hook}'"))
                risky = bool(_RISKY_SCRIPT_RE.search(cmd))
                findings.append(
                    Finding(
                        rule_id="AG-NPM-001",
                        severity="CRITICAL" if risky else "MEDIUM",
                        title=f"npm Lifecycle Hook Runs Automatically (`{hook}`)",
                        file=file_label,
                        line=1,
                        snippet=f'"{hook}": "{cmd[:90]}"',
                        message=f"The `{hook}` script executes automatically during `npm install`."
                        + (" It invokes download/shell execution commands." if risky else ""),
                        fix="Audit this script carefully; malicious npm packages commonly abuse install hooks.",
                    )
                )
    return caps, findings, None
