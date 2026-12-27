"""CLI for Apurva Guard."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Optional

from . import __version__
from .models import SEVERITY_ORDER
from .reports import format_json, format_markdown, format_sarif, format_text
from .scanner import scan_path


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="apurva-guard",
        description="Permission audits & secret/injection/supply-chain guardrails for Python, JS/TS, and npm repos.",
    )
    parser.add_argument("--version", action="version", version=f"apurva-guard {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan_p = sub.add_parser("scan", help="Scan a file or repository for capabilities and security risks.")
    scan_p.add_argument("path", type=Path, nargs="?", default=Path("."), help="File or directory to scan")
    scan_p.add_argument(
        "--format",
        choices=("text", "json", "markdown", "sarif"),
        default="text",
        help="Output report format",
    )
    scan_p.add_argument(
        "--fail-on",
        choices=("critical", "high", "medium", "low", "none"),
        default="high",
        help="Exit with code 1 if any finding meets or exceeds this severity (default: high)",
    )
    scan_p.add_argument(
        "--exclude",
        default="",
        help="Comma-separated directory or file names to skip (e.g. tests,fixtures)",
    )
    scan_p.add_argument("-o", "--output", type=Path, default=None, help="Write report to a file instead of stdout")

    args = parser.parse_args(argv)
    target: Path = args.path
    if not target.exists():
        print(f"Error: Path not found: {target}", file=sys.stderr)
        return 2

    excludes = {p.strip() for p in args.exclude.split(",") if p.strip()}
    report = scan_path(target, excludes=excludes)

    if args.format == "json":
        rendered = format_json(report)
    elif args.format == "markdown":
        rendered = format_markdown(report)
    elif args.format == "sarif":
        rendered = format_sarif(report)
    else:
        rendered = format_text(report)

    if args.output is not None:
        args.output.write_text(rendered, encoding="utf-8")
    else:
        print(rendered)

    if args.fail_on != "none":
        threshold = SEVERITY_ORDER[args.fail_on.upper()]
        if any(SEVERITY_ORDER.get(f.severity, 0) >= threshold for f in report.findings):
            return 1
    return 0
