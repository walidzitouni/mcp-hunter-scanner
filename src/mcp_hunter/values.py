"""What the engine knows about a value while it reads the code."""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from typing import Any

from mcp_hunter.models import Step

SHELL, OPTION, PATH = "shell", "option", "path"
EVERYTHING = frozenset({SHELL, OPTION, PATH})


class _Unset:
    def __repr__(self) -> str:
        return "UNSET"


UNSET = _Unset()


@dataclass(frozen=True, slots=True)
class Fact:
    """Something a check proved, or failed to prove, about a parameter."""

    text: str
    clears: frozenset[str] = frozenset()
    """Weakness classes that this check rules out."""
    part: str = ""
    """A partial guarantee that only helps in combination: no_dotdot, not_absolute, no_separator."""
    flaw: str = ""
    """Why the check is not enough."""
    minor: bool = False
    """The flaw needs an extra precondition, such as a symlink inside the folder."""
    unknown: bool = False
    conditional: bool = False
    """The check only runs in some configurations."""
    empty: bool = False
    """The value is empty or None on this branch, so there is nothing to check."""


type Facts = Mapping[str, frozenset[Fact]]
"""parameter label -> facts"""


@dataclass(frozen=True, slots=True)
class Value:
    labels: frozenset[str] = frozenset()
    """Parameters this value was built from. Empty means the caller has no influence."""
    trace: tuple[Step, ...] = ()
    facts: frozenset[Fact] = frozenset()
    """Facts true for this value only, such as 'was quoted'."""
    props: frozenset[str] = frozenset()
    const: Any = UNSET
    lead: bool = False
    """The caller controls the first character."""
    whole: bool = False
    """The value is exactly what the caller sent."""
    items: tuple[Value, ...] | None = None
    options: tuple[Any, ...] | None = None
    """Constants this value may hold, for a loop over a fixed list."""
    ref: Any = None
    """A function, class, instance, module or other thing the name refers to."""
    when_true: Facts = field(default_factory=dict, compare=False)
    when_false: Facts = field(default_factory=dict, compare=False)

    @property
    def tainted(self) -> bool:
        return bool(self.labels)

    @property
    def is_text(self) -> bool:
        return isinstance(self.const, str)

    def has(self, prop: str) -> bool:
        return prop in self.props

    def add_step(self, step: Step) -> Value:
        if not self.labels or (self.trace and self.trace[-1] == step):
            return self
        if len(self.trace) >= 24:
            return self
        return replace(self, trace=(*self.trace, step))

    def with_props(self, *props: str) -> Value:
        return replace(self, props=self.props | set(props))

    def with_fact(self, fact: Fact) -> Value:
        return replace(self, facts=self.facts | {fact})


CLEAN = Value()
POSITIVE_PROPS = frozenset({"rooted", "resolved", "normalized", "ends_sep", "commonpath", "relpath", "path"})
"""Properties that must hold on both sides of a branch to survive it."""


def meet(sides: Iterable[frozenset[Fact]], configuration_only: bool = False) -> frozenset[Fact]:
    """Facts that hold whichever branch was taken.

    When the branch depends only on configuration, a check found on one side is kept but marked conditional.
    """
    groups = list(sides)
    present = [g for g in groups if not any(f.empty for f in g)]
    if not present:
        return groups[0] if groups else frozenset()
    if len(present) == 1:
        return present[0]
    common = frozenset.intersection(*present)
    result = set(common)
    for weakness in EVERYTHING:
        if any(weakness in f.clears and not f.conditional for f in common):
            continue
        if all(any(weakness in f.clears and not f.conditional for f in g) for g in present):
            result.add(Fact("checked on every branch", clears=frozenset({weakness})))
    for fact in frozenset.union(*present) - common:
        if fact.flaw or fact.unknown:
            result.add(fact)
        elif configuration_only or fact.conditional:
            result.add(replace(fact, conditional=True))
    return frozenset(result)


def meet_maps(sides: Sequence[Facts], configuration_only: bool = False) -> dict[str, frozenset[Fact]]:
    labels = {label for side in sides for label in side}
    merged = {x: meet([side.get(x, frozenset()) for side in sides], configuration_only) for x in labels}
    return {label: facts for label, facts in merged.items() if facts}


def union_maps(*sides: Facts) -> dict[str, frozenset[Fact]]:
    result: dict[str, frozenset[Fact]] = {}
    for side in sides:
        for label, facts in side.items():
            result[label] = result.get(label, frozenset()) | facts
    return result


def join(a: Value, b: Value) -> Value:
    """Combine a value from two branches."""
    if a == b:
        return a
    first, second = (a, b) if a.labels or not b.labels else (b, a)
    both = bool(a.labels and b.labels)
    if both:
        kept = (a.props & b.props) | ((a.props | b.props) - POSITIVE_PROPS)
        facts = meet([a.facts, b.facts])
        if a.has("via_unknown") != b.has("via_unknown"):
            # One side only might be the parameter, the other certainly is. The certain side decides.
            facts = b.facts if a.has("via_unknown") else a.facts
            kept = kept - {"via_unknown"}
    else:
        kept = first.props | (second.props - POSITIVE_PROPS)
        facts = first.facts
    items = first.items
    if a.items is not None and b.items is not None:
        longer, shorter = (a.items, b.items) if len(a.items) >= len(b.items) else (b.items, a.items)
        items = longer if longer[: len(shorter)] == shorter else None
    elif both:
        items = None
    if items is None and (a.items or b.items):
        kept = kept | {"unknown_items"}
    same = type(a.const) is type(b.const) and a.const == b.const
    return Value(
        labels=a.labels | b.labels,
        trace=first.trace,
        facts=facts,
        props=frozenset(kept),
        const=a.const if same else UNSET,
        lead=a.lead or b.lead,
        whole=a.whole or b.whole,
        items=items,
        ref=a.ref if a.ref is not None else b.ref,
    )


def join_all(values: Iterable[Value]) -> Value:
    result: Value | None = None
    for value in values:
        result = value if result is None else join(result, value)
    return result if result is not None else CLEAN


def concat(parts: Iterable[Value]) -> Value:
    """Text built from several pieces: 'a' + b, f-strings, str.format and str.join."""
    pieces = [p for p in parts if not (p.is_text and p.const == "")]
    if not pieces:
        return Value(const="")
    if len(pieces) == 1:
        return replace(pieces[0], items=None, ref=None)
    if all(p.is_text for p in pieces):
        return Value(const="".join(p.const for p in pieces), props=pieces[-1].props & {"ends_sep"})
    dirty = [p for p in pieces if p.labels]
    props = {p for piece in dirty for p in piece.props} - POSITIVE_PROPS - {"root", "abs", "splat"}
    last = pieces[-1]
    if last.has("ends_sep") or (last.is_text and last.const.endswith(("/", "\\"))):
        props.add("ends_sep")
    if not dirty:
        return Value(props=frozenset(props))
    before = "".join(p.const if p.is_text else "x" for p in pieces[: pieces.index(dirty[0])])
    if before.endswith((" ", "\t")) and " -- " not in before:
        props.add("new_word")
    return Value(
        labels=frozenset().union(*(p.labels for p in dirty)),
        trace=dirty[0].trace,
        facts=meet([p.facts for p in dirty]) if len(dirty) > 1 else dirty[0].facts,
        props=frozenset(props),
        lead=pieces[0].lead,
    )


def derived(sources: Iterable[Value], *props: str) -> Value:
    """A value influenced by its sources in a way the engine does not model exactly."""
    dirty = [s for s in sources if s.labels]
    if not dirty:
        return CLEAN
    return Value(
        labels=frozenset().union(*(s.labels for s in dirty)),
        trace=dirty[0].trace,
        facts=meet([s.facts for s in dirty]) if len(dirty) > 1 else dirty[0].facts,
        props=frozenset(p for s in dirty for p in s.props if p == "via_unknown") | set(props),
        lead=any(s.lead for s in dirty),
    )
