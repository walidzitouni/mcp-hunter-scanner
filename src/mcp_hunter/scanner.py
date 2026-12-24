"""Run every detector over a project and tidy the results."""

from __future__ import annotations

from pathlib import Path

from mcp_hunter.detectors import CALL_DETECTORS, TEXT_DETECTORS
from mcp_hunter.discovery import discover
from mcp_hunter.loader import Project, load_project
from mcp_hunter.models import Confidence, Finding, ScanResult
from mcp_hunter.taint import Call, Engine


def scan(
    path: Path, min_confidence: Confidence = Confidence.MEDIUM, include_tests: bool = False
) -> ScanResult:
    return scan_project(load_project(path, include_tests), min_confidence)


def scan_project(project: Project, min_confidence: Confidence = Confidence.MEDIUM) -> ScanResult:
    found: list[Finding] = []
    discovery = discover(project)

    def listen(call: Call) -> None:
        for detector in CALL_DETECTORS:
            found.extend(detector(call))

    engine = Engine(project, listen)
    for entry in discovery.entries:
        engine.run(entry)
    for text in discovery.texts:
        for inspect in TEXT_DETECTORS:
            found.extend(inspect(text))

    notes = [*project.notes, *dict.fromkeys(engine.notes)]
    if not project.modules:
        notes.append("No Python file could be analysed.")
    elif not discovery.entries and not discovery.texts:
        notes.append("No MCP tool, resource or prompt was recognised, so nothing was checked.")
    merged = _merge(found)
    shown = [f for f in merged if f.confidence >= min_confidence]
    return ScanResult(
        root=project.root.name,
        findings=shown,
        files_scanned=len(project.modules),
        entry_points=len(discovery.entries),
        notes=notes,
        texts=len(discovery.texts),
        hidden=len(merged) - len(shown),
    )


def _merge(findings: list[Finding]) -> list[Finding]:
    """One alert per rule and code line. The most serious version wins and the other tools are listed."""
    groups: dict[tuple[str, str, int], list[Finding]] = {}
    for finding in findings:
        groups.setdefault((finding.rule.id, finding.file, finding.line), []).append(finding)
    result = []
    for group in groups.values():
        best = max(group, key=lambda f: (f.confidence, f.severity, -len(f.path)))
        best.also = sorted({f.entry for f in group} - {best.entry})
        result.append(best)
    result.sort(key=lambda f: (-f.severity, -f.confidence, f.file, f.line, f.rule.id))
    return result
