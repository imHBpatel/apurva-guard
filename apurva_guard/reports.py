"""Output formatters for Apurva Guard: terminal text, JSON, Markdown, and SARIF 2.1.0."""

from __future__ import annotations

import json

from . import __version__
from .models import SEVERITY_ORDER, ScanReport


def format_text(report: ScanReport) -> str:
    counts = report.counts_by_severity()
    caps = ", ".join(report.unique_capabilities) if report.unique_capabilities else "NONE (pure)"
    lines = [
        f"Apurva Guard Security & Permission Audit (v{__version__})",
        "=" * 60,
        f"Target        : {report.target}",
        f"Files scanned : {report.files_scanned}",
        f"Risk grade    : {report.grade}  ({report.risk_score}/100)",
        f"Findings      : {counts['CRITICAL']} critical, {counts['HIGH']} high, {counts['MEDIUM']} medium, {counts['LOW']} low",
        f"Capabilities  : {caps}",
        "",
    ]

    if not report.findings:
        lines.append("PASS: No security or supply-chain risks detected.")
    else:
        ordered = sorted(report.findings, key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), f.file, f.line))
        for f in ordered:
            lines.append(f"[{f.severity}] {f.rule_id} — {f.title}")
            lines.append(f"  --> {f.file}:{f.line}")
            if f.snippet:
                lines.append(f"      {f.snippet}")
            lines.append(f"  why: {f.message}")
            lines.append(f"  fix: {f.fix}")
            lines.append("")

    if report.parse_errors:
        lines.append("Parse warnings:")
        for pe in report.parse_errors:
            lines.append(f"  - {pe}")
    return "\n".join(lines).rstrip()


def format_json(report: ScanReport) -> str:
    payload = {
        "tool": "apurva-guard",
        "version": __version__,
        "target": report.target,
        "files_scanned": report.files_scanned,
        "grade": report.grade,
        "risk_score": report.risk_score,
        "capabilities": report.unique_capabilities,
        "severity_counts": report.counts_by_severity(),
        "findings": [
            {
                "rule_id": f.rule_id,
                "severity": f.severity,
                "title": f.title,
                "file": f.file,
                "line": f.line,
                "snippet": f.snippet,
                "message": f.message,
                "fix": f.fix,
            }
            for f in report.findings
        ],
        "parse_errors": report.parse_errors,
    }
    return json.dumps(payload, indent=2)


def format_markdown(report: ScanReport) -> str:
    counts = report.counts_by_severity()
    caps = ", ".join(f"`{c}`" for c in report.unique_capabilities) if report.unique_capabilities else "`NONE (pure)`"
    lines = [
        "## Apurva Guard Security Report",
        "",
        f"| Metric | Value |",
        f"| :--- | :--- |",
        f"| **Grade** | **{report.grade}** ({report.risk_score}/100 risk) |",
        f"| **Files Scanned** | {report.files_scanned} |",
        f"| **Findings** | {counts['CRITICAL']} Critical · {counts['HIGH']} High · {counts['MEDIUM']} Medium · {counts['LOW']} Low |",
        f"| **Capabilities** | {caps} |",
        "",
    ]
    if not report.findings:
        lines.append("No security or supply-chain risks detected.")
    else:
        lines.append("| Severity | Rule | Location | Issue |")
        lines.append("| :--- | :--- | :--- | :--- |")
        ordered = sorted(report.findings, key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), f.file, f.line))
        for f in ordered:
            lines.append(f"| **{f.severity}** | `{f.rule_id}` | `{f.file}:{f.line}` | {f.title} |")
    return "\n".join(lines)


def format_sarif(report: ScanReport) -> str:
    level_map = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}
    rules_seen: dict[str, dict] = {}
    results = []
    for f in report.findings:
        if f.rule_id not in rules_seen:
            rules_seen[f.rule_id] = {
                "id": f.rule_id,
                "shortDescription": {"text": f.title},
                "help": {"text": f.fix},
            }
        results.append(
            {
                "ruleId": f.rule_id,
                "level": level_map.get(f.severity, "warning"),
                "message": {"text": f"{f.message} Fix: {f.fix}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.file.replace("\\", "/")},
                            "region": {"startLine": max(f.line, 1)},
                        }
                    }
                ],
            }
        )
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Apurva Guard",
                        "version": __version__,
                        "rules": list(rules_seen.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2)
