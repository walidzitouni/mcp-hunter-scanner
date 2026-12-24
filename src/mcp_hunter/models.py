"""Data types shared by the detectors and the reports."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from enum import IntEnum


class Severity(IntEnum):
    """Impact if the finding is real."""

    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


class Confidence(IntEnum):
    """How sure the tool is that the finding is real."""

    LOW = 1
    MEDIUM = 2
    HIGH = 3


@dataclass(frozen=True, slots=True)
class Step:
    """One hop on the way from a tool parameter to a dangerous operation."""

    file: str
    line: int
    text: str


@dataclass(frozen=True, slots=True)
class Rule:
    id: str
    name: str
    cwe: str
    owasp: str | None
    help: str


@dataclass(slots=True)
class Finding:
    rule: Rule
    file: str
    line: int
    message: str
    severity: Severity
    confidence: Confidence
    entry: str
    """The tool, resource or prompt through which the value arrives."""
    entry_line: int
    fix: str
    guard: str = "not applicable"
    """none, flawed, not understood, conditional, or not applicable (tool text)."""
    guard_detail: str = ""
    path: tuple[Step, ...] = ()
    evidence: str = ""
    also: list[str] = field(default_factory=list)
    triage: str = ""
    parameter: str = ""
    """The tool parameter that carries the value. Empty for findings about tool text."""

    @property
    def fingerprint(self) -> str:
        """Stable identity that survives line shifts, for baselines and SARIF."""
        raw = "|".join((self.rule.id, self.file, self.entry, self.evidence))
        return hashlib.sha256(raw.encode("utf-8", "surrogatepass")).hexdigest()[:20]


@dataclass(slots=True)
class ScanResult:
    root: str
    findings: list[Finding]
    files_scanned: int
    entry_points: int
    notes: list[str]
    """Anything that makes the scan incomplete. Always shown, so silence is never mistaken for safety."""
    texts: int = 0
    """Pieces of tool text inspected for poisoning."""
    hidden: int = 0
    """Findings below the requested confidence."""
