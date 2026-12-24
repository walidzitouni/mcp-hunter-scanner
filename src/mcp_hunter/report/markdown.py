"""Markdown, for people. All text from the audited code is escaped, because it is not trusted."""

from __future__ import annotations

import re

from mcp_hunter.models import Finding, ScanResult
from mcp_hunter.unicode_text import visible


def plain(text: str) -> str:
    """Text that cannot create links, images, HTML, mentions or terminal effects."""
    text = visible(text).replace("\n", " ")
    text = re.sub(r"([\\`*_\[\]<>|#!~&@])", r"\\\1", text)
    return re.sub(r"(?i)\b(https?|ftp|www)([:.])", r"\1\\\2", text)


def code(text: str) -> str:
    """An inline code span that its content cannot close."""
    text = visible(text).replace("\n", " ").strip()
    fence = "`" * (max((len(m) for m in re.findall(r"`+", text)), default=0) + 1)
    pad = " " if text.startswith("`") or text.endswith("`") else ""
    return f"{fence}{pad}{text}{pad}{fence}"


def _finding(number: int, finding: Finding) -> list[str]:
    mapping = finding.rule.cwe + (f", {finding.rule.owasp}" if finding.rule.owasp else "")
    lines = [
        f"### {number}. {finding.rule.name}",
        "",
        f"- **Where:** {code(f'{finding.file}:{finding.line}')}",
        f"- **Severity:** {finding.severity.name.lower()}, **confidence:** {finding.confidence.name.lower()}",
        f"- **Rule:** {finding.rule.id} ({mapping})",
        f"- **What:** {plain(finding.message)}",
    ]
    if finding.guard != "not applicable":
        lines.append(f"- **Check in the code:** {finding.guard} ({plain(finding.guard_detail)})")
    if finding.also:
        lines.append(f"- **Also reached from:** {', '.join(code(name) for name in finding.also)}")
    if finding.evidence:
        lines.append(f"- **Code or text:** {code(finding.evidence)}")
    lines.append(f"- **Fix:** {finding.fix}")
    if finding.path:
        lines += ["", "Data path:", ""]
        lines += [
            f"{n}. {code(f'{step.file}:{step.line}')} {plain(step.text)}"
            for n, step in enumerate(finding.path, 1)
        ]
    if finding.triage:
        lines += ["", f"Local model note, advice only: {plain(finding.triage)}"]
    return [*lines, ""]


def render(result: ScanResult) -> str:
    count = len(result.findings)
    lines = [
        f"# MCP Hunter report: {plain(result.root)}",
        "",
        f"**{count} alert{'' if count == 1 else 's'}** in {result.files_scanned} Python files, "
        f"{result.entry_points} entry points and {result.texts} pieces of tool text.",
        "",
        "An alert is a lead to verify by hand, not a confirmed vulnerability.",
        "",
    ]
    if result.hidden:
        lines += [
            f"{result.hidden} alert{'' if result.hidden == 1 else 's'} below the requested confidence "
            "not shown. Use `--min-confidence low` to see everything.",
            "",
        ]
    if result.notes:
        lines += ["## Not analysed", "", *(f"- {plain(note)}" for note in result.notes), ""]
    if result.findings:
        lines += ["## Alerts", ""]
        for number, finding in enumerate(result.findings, 1):
            lines += _finding(number, finding)
    else:
        lines += ["No alert at this confidence. This does not prove that the server is safe.", ""]
    return "\n".join(lines)
