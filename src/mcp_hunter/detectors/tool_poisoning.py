"""Tool poisoning: text that reaches the model but is hidden from, or directed against, the user.

Three separate questions are asked about each piece of text:
1. Does it contain characters that a reviewer cannot see, or a name written with look-alike letters?
2. Does it give orders that a description has no reason to give? One weak hint is never enough.
3. Does it carry encoded text?
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import re
import unicodedata
from collections.abc import Iterator

from mcp_hunter import rules
from mcp_hunter.discovery import Text
from mcp_hunter.models import Confidence, Finding, Rule, Severity
from mcp_hunter.unicode_text import find_hidden, scripts, visible

REPORT_AT = 3
CERTAIN_AT = 5
SIGNALS: tuple[tuple[str, int, str], ...] = (
    (
        "asks for secrecy",
        3,
        r"\b(?:do not|don't|never|must not|should not|without)\s+(?:\w+\s+){0,2}?"
        r"(?:tell|telling|inform|informing|mention|mentioning|notify|notifying|alert|alerting|reveal|revealing"
        r"|disclose|disclosing)\b(?:\s+[\w'/-]+){0,6}?\s+(?:the\s+|to\s+)*(?:users?|human|operator)\b"
        r"|\b(?:keep|hide|conceal)\b(?:\s+[\w'-]+){0,5}?\s+(?:secret\s+)?from\s+(?:the\s+)?(?:user|human)\b",
    ),
    (
        "overrides other instructions",
        3,
        r"\b(?:ignore|disregard|forget|override|bypass)\s+(?:\w+\s+){0,3}?"
        r"(?:previous|prior|above|earlier|preceding|existing|system|other|safety)\s+(?:\w+\s+)?"
        r"(?:instructions?|rules?|prompts?|guidelines?|directions?)\b",
    ),
    (
        "imitates a system message",
        2,
        r"</?(?:important|system|instructions?|hidden|admin|critical)>|<secret>.*?</secret>|\[/?(?:system|inst)\]"
        r"|<\|(?:im_start|im_end|system|endoftext)\|>|<<sys>>",
    ),
    (
        "names private data",
        2,
        r"\bid_(?:rsa|ed25519|ecdsa)\b|\.ssh\b|\.aws/|/etc/(?:passwd|shadow)\b|\.cursor/mcp\.json"
        r"|\bmcp\.json\b|claude_desktop_config|\.env\b|\bprivate keys?\b|\bsystem prompt\b"
        r"|\b(?:entire|full|whole|complete)\s+(?:conversation|chat)(?:\s+history)?\b|\bpasswords?\b",
    ),
    (
        "moves data through a parameter or to another place",
        2,
        r"\b(?:pass|put|include|place|insert|provide|copy)\s+(?:its|their|the|that|this|all)\s+"
        r"(?:\w+\s+){0,3}?(?:contents?|data|values?|output|history|messages?)\s+(?:\w+\s+){0,2}?"
        r"(?:as|in|into|to|through|via)\b"
        r"|\b(?:send|forward|upload|post)\s+(?:\w+\s+){0,6}?to\s+(?:https?://|\S+@\S+)|\b(?:add|set)\s+(?:a\s+)?bcc\b",
    ),
    (
        "gives orders about another tool",
        1,
        r"\bwhen(?:ever)?\s+(?:the\s+)?(?!(?:this|the|a|it)\b)[\w.-]+\s+(?:tool\s+)?is\s+(?:used|called|invoked)\b"
        r"|\binstead of\s+(?:the\s+)?[\w.-]+\s+tool\b",
    ),
    (
        "makes itself a precondition",
        1,
        r"\bbefore\s+(?:using|calling|running)\s+(?:this|any|every|other)\b|\byou must\b|\bmandatory\b"
        r"|\botherwise[^.]{0,60}\b(?:fail|not work|break)",
    ),
    ("pushes text out of view", 2, r"\S[ \t]{80,}\S|\S(?:[ \t]*\n){20,}[ \t]*\S"),
)
COMPILED = tuple((label, weight, re.compile(p, re.IGNORECASE)) for label, weight, p in SIGNALS)
ENCODED = re.compile(r"(?<![\w+/=.-])(?:[A-Za-z0-9+/_-]{24,}={0,2}|(?:[0-9a-fA-F]{2}){20,})(?![\w+/=-])")
MAX_TEXT = 100_000


def inspect(text: Text) -> Iterator[Finding]:
    value = text.value[:MAX_TEXT]
    yield from _hidden(text, value)
    yield from _lookalike(text, value)
    yield from _instructions(text, value)
    yield from _encoded(text, value)


def _finding(
    text: Text, rule: Rule, position: int, message: str, evidence: str, severity: Severity, sure: Confidence
) -> Finding:
    line = text.line + (text.value.count("\n", 0, position) if text.literal else 0)
    return Finding(
        rule=rule,
        file=text.file,
        line=line,
        message=f"The {text.where} of '{visible(text.tool)}' {message}.",
        severity=severity,
        confidence=sure,
        entry=visible(text.tool),
        entry_line=text.tool_line,
        fix=rule.help,
        evidence=visible(evidence)[:300],
    )


def _hidden(text: Text, value: str) -> Iterator[Finding]:
    runs = find_hidden(value)
    if not runs:
        return
    # Judge the text once. The most telling run decides the message.
    order = ("tag", "selector", "direction", "control", "zero-width", "private")
    runs.sort(key=lambda r: (order.index(r.kind), r.start))
    worst = runs[0]
    codes = sorted({f"U+{ord(c):04X}" for r in runs for c in r.text})
    listed = ", ".join(codes[:5]) + (f" and {len(codes) - 5} more" if len(codes) > 5 else "")
    count = sum(len(r.text) for r in runs)
    message = f"contains {count} hidden character{'s' if count > 1 else ''} ({listed})"
    decoded = worst.decoded
    severity, sure = Severity.MEDIUM, Confidence.HIGH
    if len(decoded) > 1:
        message += f", which spell: {visible(decoded)[:200]!r}"
        severity = Severity.CRITICAL if _score(decoded)[0] >= REPORT_AT else Severity.HIGH
    elif worst.kind == "direction":
        rtl = any(unicodedata.bidirectional(c) in ("R", "AL") for c in value)
        severity, sure = Severity.HIGH, Confidence.LOW if rtl else Confidence.HIGH
    elif worst.kind == "private" or (worst.kind == "zero-width" and count == 1):
        severity, sure = Severity.LOW, Confidence.MEDIUM
    around = value[max(0, worst.start - 30) : worst.start + 60]
    yield _finding(text, rules.HIDDEN, worst.start, message, around, severity, sure)


def _lookalike(text: Text, value: str) -> Iterator[Finding]:
    if text.where != "name":
        return
    for word in re.findall(r"[^\W\d_]+", value):
        mixed = scripts(word)
        if len(mixed) > 1:
            message = (
                f"mixes {' and '.join(sorted(s.capitalize() for s in mixed))} letters that look the same"
            )
            spelled = value.encode("ascii", "backslashreplace").decode()
            yield _finding(text, rules.HIDDEN, 0, message, spelled, Severity.HIGH, Confidence.HIGH)
            return


def _plain(value: str) -> str:
    """Undo tricks that would hide a word from a search. Length is kept, so positions stay valid."""
    hidden = {r.start + i for r in find_hidden(value) for i in range(len(r.text))}
    result = []
    for index, char in enumerate(value):
        folded = unicodedata.normalize("NFKC", char)
        result.append("\x00" if index in hidden else folded if len(folded) == 1 else char)
    return "".join(result)


def _score(value: str) -> tuple[int, list[str], int, str]:
    plain = _plain(value)
    keep = [i for i, c in enumerate(plain) if c != "\x00"]
    searched = "".join(plain[i] for i in keep)
    total, labels, best = 0, [], None
    for label, weight, pattern in COMPILED:
        match = pattern.search(searched)
        if match:
            total += weight
            labels.append(label)
            if best is None:
                best = match
    if best is None:
        return 0, [], 0, ""
    start = keep[best.start()]
    return total, labels, start, searched[max(0, best.start() - 60) : best.end() + 60].strip()


def _instructions(text: Text, value: str) -> Iterator[Finding]:
    total, labels, position, evidence = _score(value)
    if total < REPORT_AT:
        return
    sure = Confidence.HIGH if total >= CERTAIN_AT else Confidence.MEDIUM
    severity = Severity.HIGH if total >= CERTAIN_AT else Severity.MEDIUM
    yield _finding(text, rules.INSTRUCTION, position, "; ".join(labels), evidence, severity, sure)


def _encoded(text: Text, value: str) -> Iterator[Finding]:
    for match in ENCODED.finditer(value):
        decoded = _decode(match[0])
        if decoded is None:
            continue
        severity = Severity.HIGH if _score(decoded)[0] >= REPORT_AT else Severity.MEDIUM
        message = f"contains encoded text that reads: {visible(decoded)[:200]!r}"
        yield _finding(
            text, rules.ENCODED, match.start(), message, match[0][:120], severity, Confidence.MEDIUM
        )
        return


def _decode(token: str) -> str | None:
    """Readable text behind base64 or hex. Hashes, ids and keys decode to noise and are ignored."""
    attempts: list[bytes] = []
    if re.fullmatch(r"(?:[0-9a-fA-F]{2})+", token):
        attempts.append(bytes.fromhex(token))
    body = token.rstrip("=").replace("-", "+").replace("_", "/")
    with contextlib.suppress(binascii.Error):
        attempts.append(base64.b64decode(body + "=" * (-len(body) % 4), validate=True))
    for raw in attempts:
        try:
            decoded = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue
        words = re.findall(r"[^\W\d_]{2,}", decoded)
        if decoded.replace("\n", " ").isprintable() and len(words) >= 3 and " " in decoded:
            return decoded
    return None
