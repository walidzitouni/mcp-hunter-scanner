"""Is each kind of check judged correctly?"""

import time

import pytest

from mcp_hunter import guards
from mcp_hunter.values import OPTION, PATH, SHELL, Value

RAW = Value(frozenset({"x"}), lead=True, whole=True)


def clears(facts: frozenset, weakness: str) -> bool:
    return guards.judge(RAW, facts, weakness).state == "safe"


@pytest.mark.parametrize(
    ("pattern", "how", "shell", "option", "path"),
    [
        (r"[a-z0-9]+", "fullmatch", True, True, True),
        (r"^[a-z0-9]+$", "match", True, True, True),
        (r"^[\w-]+$", "match", True, False, True),
        (r"^[\w./-]+$", "match", True, False, False),
        (r"^\w[\w./-]*$", "match", True, True, False),
        (r"[a-z0-9]+", "match", False, False, False),  # not anchored at the end
        (r"[a-z0-9]+$", "search", False, False, False),  # not anchored at the start
        (r"^.*$", "match", False, False, False),
        (r"^[^;]+$", "match", False, False, False),
        (r"^(main|dev)$", "match", True, True, True),
        (r"^https?://.+$", "match", False, True, False),
        (r"^a|b$", "match", False, False, False),  # the anchors belong to different branches
    ],
)
def test_accepting_patterns(pattern: str, how: str, shell: bool, option: bool, path: bool) -> None:
    facts = guards.accepted_by(pattern, how)
    assert (clears(facts, SHELL), clears(facts, OPTION), clears(facts, PATH)) == (shell, option, path)


def test_pattern_is_never_executed() -> None:
    start = time.perf_counter()
    guards.accepted_by(r"^(a+)+(b+)+(c*)*$" * 20, "match")
    assert time.perf_counter() - start < 1


def test_invalid_pattern_is_reported_as_unknown() -> None:
    assert guards.judge(RAW, guards.accepted_by("([", "match"), SHELL).state == "not understood"


def test_rejecting_patterns() -> None:
    assert clears(guards.rejected_by(r"[;|&$`<>\n(]"), SHELL)
    assert not clears(guards.rejected_by(r"[;&]"), SHELL)
    assert clears(guards.rejected_by(r"[/\\]"), PATH)


def test_substitution() -> None:
    assert clears(guards.substituted(r"[^a-zA-Z0-9_]", "_"), PATH)
    assert not clears(guards.substituted(r"[^a-zA-Z0-9_]", "../"), PATH)
    assert not clears(guards.substituted(r"\.\./", ""), PATH)


def test_dotdot_check_needs_absolute_check() -> None:
    alone = frozenset({guards.NO_DOTDOT})
    verdict = guards.judge(RAW, alone, PATH)
    assert verdict.state == "flawed" and "absolute" in verdict.detail
    assert guards.judge(RAW, alone | {guards.NOT_ABSOLUTE}, PATH).state == "safe"
    anchored = Value(frozenset({"x"}))  # "/srv/" + x cannot become absolute
    assert guards.judge(anchored, alone, PATH).state == "safe"


def test_unknown_check_is_not_trusted() -> None:
    assert guards.judge(RAW, {guards.unknown_guard("validate")}, PATH).state == "not understood"
