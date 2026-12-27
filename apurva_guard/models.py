"""Data models for Apurva Guard findings and permission manifests."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

SEVERITY_ORDER = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
SEVERITY_WEIGHT = {"LOW": 3, "MEDIUM": 10, "HIGH": 25, "CRITICAL": 40}


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str  # LOW | MEDIUM | HIGH | CRITICAL
    title: str
    file: str
    line: int
    snippet: str
    message: str
    fix: str


@dataclass(frozen=True)
class CapabilityUse:
    name: str  # e.g. "net", "fs.read", "fs.write", "shell", "env", "db", "exec"
    file: str
    line: int
    detail: str = ""
    resource: Optional[str] = None

    @property
    def label(self) -> str:
        return f'{self.name}("{self.resource}")' if self.resource else self.name


@dataclass
class ScanReport:
    target: str
    files_scanned: int = 0
    capabilities: list[CapabilityUse] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    parse_errors: list[str] = field(default_factory=list)

    @property
    def unique_capabilities(self) -> list[str]:
        return sorted({c.label for c in self.capabilities})

    @property
    def risk_score(self) -> int:
        total = sum(SEVERITY_WEIGHT.get(f.severity, 0) for f in self.findings)
        # Mild extra score for combining sensitive caps like env + net or exec + net.
        cap_names = {c.name for c in self.capabilities}
        if ("env" in cap_names or "fs.read" in cap_names) and "net" in cap_names:
            total += 5
        if "exec" in cap_names and "net" in cap_names:
            total += 15
        return min(total, 100)

    @property
    def grade(self) -> str:
        score = self.risk_score
        if score == 0:
            return "A"
        if score <= 15:
            return "B"
        if score <= 35:
            return "C"
        if score <= 65:
            return "D"
        return "F"

    def counts_by_severity(self) -> dict[str, int]:
        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for f in self.findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        return counts
