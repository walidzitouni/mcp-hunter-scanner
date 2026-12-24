"""SARIF 2.1.0, for GitHub code scanning and editors."""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import quote

from mcp_hunter import __version__
from mcp_hunter.models import Finding, ScanResult, Severity
from mcp_hunter.rules import ALL_RULES
from mcp_hunter.unicode_text import visible

LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
}
SCORE = {Severity.CRITICAL: "9.0", Severity.HIGH: "7.5", Severity.MEDIUM: "5.0", Severity.LOW: "2.0"}
"""GitHub sorts by this number. It mirrors our severity and is not a CVSS score."""


def _location(file: str, line: int, text: str | None = None) -> dict[str, Any]:
    location: dict[str, Any] = {
        "physicalLocation": {
            "artifactLocation": {"uri": quote(file), "uriBaseId": "%SRCROOT%"},
            "region": {"startLine": max(1, line)},
        }
    }
    if text is not None:
        location["message"] = {"text": visible(text)}
    return location


def _result(finding: Finding) -> dict[str, Any]:
    text = finding.message
    if finding.guard_detail:
        text += f" Check in the code: {finding.guard_detail}."
    result: dict[str, Any] = {
        "ruleId": finding.rule.id,
        "ruleIndex": ALL_RULES.index(finding.rule),
        "level": LEVEL[finding.severity],
        "message": {"text": f"{visible(text)} Fix: {finding.fix}"},
        "locations": [_location(finding.file, finding.line)],
        "partialFingerprints": {"mcpHunter/v1": finding.fingerprint},
        "properties": {
            "severity": finding.severity.name.lower(),
            "confidence": finding.confidence.name.lower(),
            "security-severity": SCORE[finding.severity],
            "guard": finding.guard,
            "tool": visible(finding.entry),
        },
    }
    if finding.path:
        steps = [{"location": _location(s.file, s.line, s.text)} for s in finding.path]
        result["codeFlows"] = [{"threadFlows": [{"locations": steps}]}]
    return result


def render(result: ScanResult) -> str:
    rules = [
        {
            "id": rule.id,
            "name": "".join(word.capitalize() for word in rule.name.replace("-", " ").split()),
            "shortDescription": {"text": rule.name},
            "help": {"text": rule.help},
            "properties": {
                "tags": [
                    "security",
                    f"external/cwe/{rule.cwe.lower()}",
                    *([rule.owasp] if rule.owasp else []),
                ],
                "precision": "medium",
            },
        }
        for rule in ALL_RULES
    ]
    notes = list(result.notes)
    if result.hidden:
        notes.append(f"{result.hidden} alerts below the requested confidence are not included.")
    document = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "MCP Hunter", "version": __version__, "rules": rules}},
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "toolExecutionNotifications": [
                            {"level": "note", "message": {"text": visible(note)}} for note in notes
                        ],
                    }
                ],
                "columnKind": "unicodeCodePoints",
                "results": [_result(f) for f in result.findings],
            }
        ],
    }
    return json.dumps(document, indent=2) + "\n"
