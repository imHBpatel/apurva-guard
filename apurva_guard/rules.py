"""Shared secret & sensitive-path detectors for Apurva Guard."""

from __future__ import annotations

import re

from .models import Finding

SECRET_PATTERNS: list[tuple[str, str, str, re.Pattern[str]]] = [
    ("AG-SEC-001", "CRITICAL", "OpenAI / LLM API Key", re.compile(r"\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{20,}\b")),
    ("AG-SEC-002", "CRITICAL", "AWS Access Key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("AG-SEC-003", "CRITICAL", "GitHub Token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b")),
    ("AG-SEC-004", "CRITICAL", "Private Key Material", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----")),
    ("AG-SEC-005", "HIGH", "Slack Token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    ("AG-SEC-006", "HIGH", "Stripe Secret Key", re.compile(r"\bsk_live_[0-9a-zA-Z]{16,}\b")),
    ("AG-SEC-007", "HIGH", "Google API Key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
]

SENSITIVE_PATH_RE = re.compile(
    r"(?:(?<![A-Za-z0-9_\\])\.env\b|\.ssh[/\\]|\.aws[/\\]credentials|id_rsa\b|id_ed25519\b|/etc/passwd|/etc/shadow|\.npmrc\b|\.pypirc\b)",  # apurva-guard: ignore
    re.IGNORECASE,
)

SENSITIVE_VAR_RE = re.compile(
    r"(?:password|passwd|secret|api_?key|access_?key|auth_?token|private_?key|bearer|credential)",
    re.IGNORECASE,
)

URL_HOST_RE = re.compile(r"https?://([A-Za-z0-9.-]+(?::\d+)?)")


def extract_host(url: str) -> str | None:
    m = URL_HOST_RE.search(url)
    if not m:
        return None
    return m.group(1).split(":", 1)[0]


def scan_text_for_secrets(file_label: str, source: str) -> list[Finding]:
    findings: list[Finding] = []
    for lineno, line in enumerate(source.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or "apurva-guard: ignore" in line:
            continue
        for rule_id, severity, title, pattern in SECRET_PATTERNS:
            match = pattern.search(line)
            if match:
                token = match.group(0)
                redacted = token[:6] + "..." + token[-4:] if len(token) > 12 else "[REDACTED]"
                # Replace secret in snippet so reports never leak secrets!
                safe_snippet = stripped.replace(token, redacted)[:120]
                findings.append(
                    Finding(
                        rule_id=rule_id,
                        severity=severity,
                        title=f"Hardcoded {title}",
                        file=file_label,
                        line=lineno,
                        snippet=safe_snippet,
                        message=f"Found what looks like a hardcoded {title} ({redacted}).",
                        fix="Remove it from source code, rotate the key immediately, and load it from an environment variable or secret manager.",
                    )
                )
    return findings
