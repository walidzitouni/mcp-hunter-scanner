"""JSON, for scripts. ASCII only, so hidden characters stay visible as escapes."""

from __future__ import annotations

import json

from mcp_hunter import __version__
from mcp_hunter.models import Finding, ScanResult


def _finding(finding: Finding) -> dict[str, object]:
    return {
        "rule": finding.rule.id,
        "title": finding.rule.name,
        "severity": finding.severity.name.lower(),
        "confidence": finding.confidence.name.lower(),
        "cwe": finding.rule.cwe,
        "owasp": finding.rule.owasp,
        "file": finding.file,
        "line": finding.line,
        "tool": finding.entry,
        "tool_line": finding.entry_line,
        "also_reached_from": finding.also,
        "message": finding.message,
        "guard": {"verdict": finding.guard, "detail": finding.guard_detail},
        "data_path": [{"file": s.file, "line": s.line, "step": s.text} for s in finding.path],
        "evidence": finding.evidence,
        "fix": finding.fix,
        "fingerprint": finding.fingerprint,
        "model_note": finding.triage or None,
    }


def render(result: ScanResult) -> str:
    document = {
        "scanner": {"name": "mcp-hunter", "version": __version__},
        "target": result.root,
        "files_scanned": result.files_scanned,
        "entry_points": result.entry_points,
        "texts_inspected": result.texts,
        "hidden_low_confidence": result.hidden,
        "limits": result.notes,
        "findings": [_finding(f) for f in result.findings],
    }
    return json.dumps(document, indent=2) + "\n"
