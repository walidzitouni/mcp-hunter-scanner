"""Shared logic: turn a dangerous value and its checks into a finding."""

from __future__ import annotations

from mcp_hunter.guards import Verdict, judge
from mcp_hunter.models import Confidence, Finding, Rule, Severity
from mcp_hunter.taint import Call
from mcp_hunter.values import EVERYTHING, Fact, Value

ORDER = ("none", "flawed", "not understood", "conditional", "safe")


def verdict_for(call: Call, value: Value, weakness: str) -> tuple[str, Verdict] | None:
    """The worst verdict over the parameters in a value, or None when all are safe."""
    worst: tuple[str, Verdict] | None = None
    for label in sorted(value.labels):
        facts: frozenset[Fact] = value.facts | call.facts.get(label, frozenset())
        verdict = judge(value, facts, weakness)
        if verdict.state == "safe":
            continue
        if worst is None or ORDER.index(verdict.state) < ORDER.index(worst[1].state):
            worst = (label, verdict)
    return worst


def build(
    call: Call,
    rule: Rule,
    value: Value,
    weakness: str,
    action: str,
    severity: Severity,
    confidence: Confidence = Confidence.HIGH,
) -> Finding | None:
    assert weakness in EVERYTHING
    judged = verdict_for(call, value, weakness)
    if judged is None:
        return None
    label, verdict = judged
    if value.has("via_unknown") or verdict.state == "conditional" or verdict.minor:
        confidence = Confidence.LOW
    elif call.guessed or verdict.state == "not understood":
        confidence = min(confidence, Confidence.MEDIUM)
    if value.whole and verdict.state == "none":
        severity = min(severity, Severity.MEDIUM)
        note = " The whole value is chosen by the caller, so this may be the tool's intended purpose."
    else:
        note = ""
    return Finding(
        rule=rule,
        file=call.module.file,
        line=call.node.lineno,
        message=f"'{label.split('[')[0]}' from {call.entry.kind} '{call.tool}' {action}.{note}",
        severity=severity,
        confidence=confidence,
        entry=call.tool,
        parameter=label.split("[")[0],
        entry_line=call.entry.line,
        fix=rule.help,
        guard=verdict.state,
        guard_detail=verdict.detail,
        path=(*value.trace, call.step(action)),
        evidence=call.module.source(call.node.lineno)[:300],
    )
