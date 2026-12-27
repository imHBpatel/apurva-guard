"""Recursive filesystem scanner for Apurva Guard."""

from __future__ import annotations

from pathlib import Path

from .js_scanner import scan_js, scan_package_json
from .mcp_scanner import is_mcp_config_name, scan_mcp_config
from .models import ScanReport
from .py_scanner import scan_python

SKIP_DIRS = {
    ".git",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    "env",
    "dist",
    "build",
    ".next",
    ".pytest_cache",
    ".mypy_cache",
}

PY_EXTS = {".py"}
JS_EXTS = {".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"}
MAX_FILE_BYTES = 2 * 1024 * 1024  # 2 MB cap per file


def _iter_files(target: Path, excludes: set[str]):
    if target.is_file():
        yield target
        return
    skip = SKIP_DIRS | excludes
    for path in sorted(target.rglob("*")):
        if not path.is_file():
            continue
        if any(part in skip for part in path.relative_to(target).parts):
            continue
        yield path


def scan_path(target: Path, *, excludes: set[str] | None = None) -> ScanReport:
    report = ScanReport(target=str(target))
    base = target.parent if target.is_file() else target
    exclude_set = excludes or set()

    for path in _iter_files(target, exclude_set):
        ext = path.suffix.lower()
        name = path.name.lower()
        if ext not in PY_EXTS and ext not in JS_EXTS and name != "package.json" and not is_mcp_config_name(name):
            continue
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                continue
            source = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        rel = str(path.relative_to(base)) if path != target else path.name
        report.files_scanned += 1

        if ext in PY_EXTS:
            caps, finds, err = scan_python(rel, source)
            report.capabilities.extend(caps)
            report.findings.extend(finds)
            if err:
                report.parse_errors.append(err)
        elif name == "package.json":
            caps, finds, err = scan_package_json(rel, source)
            report.capabilities.extend(caps)
            report.findings.extend(finds)
            if err:
                report.parse_errors.append(err)
        elif is_mcp_config_name(name):
            caps, finds, err = scan_mcp_config(rel, source)
            report.capabilities.extend(caps)
            report.findings.extend(finds)
            if err:
                report.parse_errors.append(err)
        elif ext in JS_EXTS:
            caps, finds = scan_js(rel, source)
            report.capabilities.extend(caps)
            report.findings.extend(finds)

    return report
