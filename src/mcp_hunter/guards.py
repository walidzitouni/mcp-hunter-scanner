"""Judge checks: is this one enough, and if not, why?

Regular expressions found in audited code are inspected as data and never executed. A hostile pattern
could otherwise freeze the scanner (ReDoS).
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from mcp_hunter.values import EVERYTHING, OPTION, PATH, SHELL, Fact, Value

SHELL_CHARACTERS = frozenset(";|&$`<>\n(")
SEPARATORS = frozenset("/\\")

ALLOWLIST = Fact("compared with a fixed set of values", clears=EVERYTHING)
SIMPLE_TEXT = Fact("limited to letters and digits", clears=EVERYTHING)
EMPTY = Fact("empty on this branch", clears=EVERYTHING, empty=True)
CONTAINED = Fact("resolved path is inside the allowed folder", clears=frozenset({PATH, OPTION}))
FILE_NAME = Fact("reduced to a file name", clears=frozenset({PATH}))
QUOTED = Fact("quoted with shlex.quote", clears=frozenset({SHELL}))
NO_DASH = Fact("cannot start with '-'", clears=frozenset({OPTION}))
NO_DOTDOT = Fact("'..' is rejected", part="no_dotdot")
NOT_ABSOLUTE = Fact("absolute paths are rejected", part="not_absolute")
NO_SEPARATOR = Fact("path separators are rejected", part="no_separator")
NOT_RESOLVED = Fact(
    "folder check on a path that was not resolved",
    flaw="the path is compared before '..' and symlinks are resolved, so '../' passes the check",
)
SYMLINK = Fact(
    "folder check without resolving symlinks",
    flaw="the path is normalised but symlinks are not resolved, "
    "so a symlink inside the folder can lead outside",
    minor=True,
)
PREFIX = Fact(
    "prefix check without a separator",
    flaw="a plain prefix comparison also accepts sibling folders, "
    "for example '/srv/notes-private' for '/srv/notes'",
)
START_ONLY = Fact("only the beginning is checked", flaw="only the beginning of the value is checked")
PART_ONLY = Fact("only a part is checked", flaw="only one part of the value is checked, not all of it")
NO_NAMES = Fact("letters are rejected", part="no_names")
"""Python code without letters or underscores cannot name, and so cannot call, a function."""
DENYLIST = Fact(
    "some characters are rejected", flaw="some characters are rejected, but not every dangerous one"
)
REPLACED = Fact(
    "'..' is removed with replace()",
    flaw="replace() runs once, so '....//' becomes '../' after the inner part is removed",
)


@dataclass(frozen=True, slots=True)
class Regex:
    pattern: str


@dataclass(frozen=True, slots=True)
class Verdict:
    state: str
    """safe, conditional, flawed, not understood, or none"""
    detail: str
    minor: bool = False


def unknown_guard(name: str) -> Fact:
    return Fact(f"passed to {name}()", unknown=True)


def judge(value: Value, facts: Iterable[Fact], weakness: str) -> Verdict:
    """Decide whether the checks applied to one parameter rule out a weakness."""
    known = frozenset(facts)
    sure = {f for f in known if not f.conditional}
    if any(weakness in f.clears for f in sure):
        return Verdict("safe", "")
    if weakness == PATH and _path_parts_ok(value, sure):
        return Verdict("safe", "")
    if any(weakness in f.clears for f in known) or (weakness == PATH and _path_parts_ok(value, known)):
        return Verdict("conditional", "the check only runs in some configurations")
    flaws = [f for f in known if f.flaw]
    if weakness == PATH:
        parts = {f.part for f in known}
        if "no_dotdot" in parts:
            flaws.append(Fact("", flaw="'..' is rejected, but an absolute path replaces the base folder"))
        elif "not_absolute" in parts:
            flaws.append(Fact("", flaw="absolute paths are rejected, but '../' is not"))
    if flaws:
        ordered = sorted(flaws, key=lambda f: (f.minor, f.flaw))
        return Verdict("flawed", ordered[0].flaw, minor=all(f.minor for f in flaws))
    unknown = sorted(f.text for f in known if f.unknown)
    if unknown:
        return Verdict("not understood", f"the value is {unknown[0]}, which the tool could not judge")
    return Verdict("none", "no check was found between the parameter and this operation")


def _path_parts_ok(value: Value, facts: Iterable[Fact]) -> bool:
    parts = {f.part for f in facts}
    if "no_separator" in parts:
        return True
    can_be_absolute = value.lead or value.has("abs")
    return "no_dotdot" in parts and (not can_be_absolute or "not_absolute" in parts)


# --- regular expressions -------------------------------------------------------------------------------

_PROBES = "/\\.-\n" + "".join(sorted(SHELL_CHARACTERS)) + " "
_CATEGORY = {
    "CATEGORY_DIGIT": lambda c: c.isdigit(),
    "CATEGORY_NOT_DIGIT": lambda c: not c.isdigit(),
    "CATEGORY_WORD": lambda c: c.isalnum() or c == "_",
    "CATEGORY_NOT_WORD": lambda c: not (c.isalnum() or c == "_"),
    "CATEGORY_SPACE": lambda c: c.isspace(),
    "CATEGORY_NOT_SPACE": lambda c: not c.isspace(),
}


def _parse(pattern: str) -> list[Any] | None:
    if len(pattern) > 1000:
        return None
    try:
        return list(re._parser.parse(pattern))  # type: ignore[attr-defined]
    except (re.error, RecursionError, OverflowError, ValueError):
        return None


def _in_set(items: Iterable[Any], char: str) -> bool:
    negated = found = False
    for op, arg in items:
        name = str(op)
        if name == "NEGATE":
            negated = True
        elif name == "LITERAL":
            found |= arg == ord(char)
        elif name == "RANGE":
            found |= arg[0] <= ord(char) <= arg[1]
        elif name == "CATEGORY":
            test = _CATEGORY.get(str(arg))
            found |= test(char) if test else True  # type: ignore[no-untyped-call]
    return found != negated


def _accepted(tokens: Iterable[Any], char: str) -> bool:
    """Can this character appear anywhere in text matched by the tokens? Unknown syntax counts as yes."""
    for op, arg in tokens:
        name = str(op)
        if name == "LITERAL":
            hit = arg == ord(char)
        elif name == "NOT_LITERAL":
            hit = arg != ord(char)
        elif name == "ANY":
            hit = char != "\n"
        elif name == "IN":
            hit = _in_set(arg, char)
        elif name in ("MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT"):
            hit = _accepted(arg[2], char)
        elif name == "SUBPATTERN":
            hit = _accepted(arg[3], char)
        elif name == "ATOMIC_GROUP":
            hit = _accepted(arg, char)
        elif name == "BRANCH":
            hit = any(_accepted(branch, char) for branch in arg[1])
        elif name in ("AT", "ASSERT", "ASSERT_NOT", "GROUPREF"):
            hit = False
        else:
            hit = True
        if hit:
            return True
    return False


def _first_accepts_dash(tokens: list[Any]) -> bool:
    for op, arg in tokens:
        name = str(op)
        if name in ("AT", "ASSERT", "ASSERT_NOT"):
            continue
        optional = name in ("MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT") and arg[0] == 0
        if _accepted([(op, arg)], "-"):
            return True
        if not optional:
            return False
    return True


def _alphabet_facts(allowed: set[str], dash_first: bool, label: str) -> frozenset[Fact]:
    clears = set()
    if not allowed & SHELL_CHARACTERS:
        clears.add(SHELL)
    if not dash_first:
        clears.add(OPTION)
    facts = set()
    if not allowed & SEPARATORS:
        facts.add(NO_SEPARATOR)
    if "." not in allowed:
        facts.add(NO_DOTDOT)
    if clears:
        facts.add(Fact(label, clears=frozenset(clears)))
    return frozenset(facts)


def accepted_by(pattern: str, how: str) -> frozenset[Fact]:
    """Facts proved when text matches a pattern (how: match, fullmatch or search)."""
    tokens = _parse(pattern)
    if tokens is None:
        return frozenset({unknown_guard("a regular expression")})
    starts = bool(tokens) and str(tokens[0][0]) == "AT" and "BEGINNING" in str(tokens[0][1])
    ends = bool(tokens) and str(tokens[-1][0]) == "AT" and "END" in str(tokens[-1][1])
    if how != "fullmatch" and not (ends and (starts or how == "match")):
        return frozenset({START_ONLY})
    allowed = {c for c in _PROBES if _accepted(tokens, c)}
    facts = _alphabet_facts(allowed, _first_accepts_dash(tokens), "matched a restrictive pattern")
    loose = Fact("matched a pattern", flaw="the pattern still accepts dangerous characters")
    result = facts | {loose} if len(facts) < 3 else facts
    # Python also reads letters such as the full-width 'a' as part of a name.
    letters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_\u00e9\uff41"
    return result if any(_accepted(tokens, c) for c in letters) else result | {NO_NAMES}


def rejected_by(pattern: str) -> frozenset[Fact]:
    """Facts proved when re.search finds nothing."""
    tokens = _parse(pattern)
    if tokens is None:
        return frozenset({unknown_guard("a regular expression")})
    if len(tokens) == 1 and str(tokens[0][0]) in ("MAX_REPEAT", "MIN_REPEAT"):
        tokens = list(tokens[0][1][2])
    if len(tokens) == 1 and str(tokens[0][0]) in ("IN", "LITERAL"):
        return rejected_characters({c for c in _PROBES if _accepted(tokens, c)})
    if pattern in (r"\.\.", "[.][.]", r"\.{2}"):
        return frozenset({NO_DOTDOT})
    return frozenset({DENYLIST})


def rejected_characters(rejected: Iterable[str]) -> frozenset[Fact]:
    gone = set(rejected)
    facts: set[Fact] = set()
    if ".." in gone or "." in gone or "../" in gone:
        facts.add(NO_DOTDOT)
    if "/" in gone:
        facts.add(NO_SEPARATOR)
    if gone >= SHELL_CHARACTERS - {"("}:
        facts.add(Fact("shell characters are rejected", clears=frozenset({SHELL})))
    if "-" in gone:
        facts.add(NO_DASH)
    return frozenset(facts) or frozenset({DENYLIST})


def substituted(pattern: str, replacement: Any) -> frozenset[Fact]:
    """Facts proved by re.sub(pattern, replacement, value): every matched character is gone."""
    tokens = _parse(pattern)
    if tokens is None:
        return frozenset({unknown_guard("re.sub")})
    if len(tokens) == 1 and str(tokens[0][0]) in ("MAX_REPEAT", "MIN_REPEAT"):
        tokens = list(tokens[0][1][2])
    if len(tokens) != 1 or str(tokens[0][0]) not in ("IN", "NOT_LITERAL", "LITERAL"):
        return frozenset({REPLACED if ".." in pattern.replace("\\", "") else DENYLIST})
    allowed = {c for c in _PROBES if not _accepted(tokens, c)}
    allowed |= set(replacement) if isinstance(replacement, str) else set(_PROBES)
    return _alphabet_facts(allowed, "-" in allowed, "unsafe characters are replaced")
