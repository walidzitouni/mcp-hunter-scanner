"""Follow tool parameters through the code.

The engine reads one entry point at a time, statement by statement, as an interpreter would, but with
descriptions of values (`Value`) instead of real ones. Calls to functions in the project are followed.
Every call is offered to the detectors, which decide whether it is dangerous.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field, replace
from typing import Any

from mcp_hunter import guards, known
from mcp_hunter.discovery import EntryPoint, clean_annotation, field_pattern, unwrap_annotation
from mcp_hunter.guards import Regex
from mcp_hunter.loader import FunctionNode, Module, Project, Scope
from mcp_hunter.models import Step
from mcp_hunter.values import (
    CLEAN,
    UNSET,
    Fact,
    Facts,
    Value,
    concat,
    derived,
    join,
    join_all,
    meet,
    meet_maps,
    union_maps,
)

MAX_DEPTH = 10
MAX_WORK = 250_000
VALIDATOR = re.compile(
    r"valid|check|sanit|safe|secure|ensure|allow|permit|verify|confine|restrict|escape|guard|assert", re.I
)


@dataclass(frozen=True, slots=True)
class External:
    """Something outside the project, known by its full name, such as subprocess.run."""

    name: str


@dataclass(eq=False, slots=True)
class Instance:
    scope: Scope
    attrs: dict[str, Value] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class Bound:
    """A function together with the object it belongs to."""

    scope: Scope
    owner: Value | None = None
    env: Any = field(default=None, compare=False)


@dataclass(frozen=True, slots=True)
class Method:
    """A method of a value that is not a project class, such as str.format."""

    receiver: Value
    name: str


@dataclass(frozen=True, slots=True)
class Partial:
    func: Value
    args: tuple[Value, ...]
    kwargs: tuple[tuple[str, Value], ...]


@dataclass(frozen=True, slots=True)
class Table:
    """A dict display. Used for handler tables and keyword arguments."""

    entries: tuple[tuple[Any, Value], ...]


@dataclass(slots=True)
class State:
    env: dict[str, Value]
    facts: dict[str, frozenset[Fact]]
    alive: bool = True
    tool: str | None = None
    steered: bool = False
    """The current branch was chosen by the caller's input."""

    def copy(self) -> State:
        return State(dict(self.env), dict(self.facts), self.alive, self.tool, self.steered)

    def refine(self, facts: Facts) -> State:
        if facts:
            self.facts = union_maps(self.facts, facts)
            for label, proved in facts.items():
                if (
                    "[" in label
                    and not label.endswith("[*]")
                    and any(f.clears and not f.empty for f in proved)
                ):
                    whole = label.split("[", 1)[0]
                    self.facts[whole] = self.facts.get(whole, frozenset()) | {guards.PART_ONLY}
        return self


@dataclass(slots=True)
class Frame:
    scope: Scope
    owner: Value | None
    depth: int
    closure: dict[str, Value] | None = None
    exits: list[tuple[Value, Facts, bool]] = field(default_factory=list)
    guessed: bool = False
    """Reached through a method that was matched by name only."""


@dataclass(slots=True)
class Call:
    """A call offered to the detectors."""

    entry: EntryPoint
    tool: str
    module: Module
    node: ast.Call
    name: str
    """Full external name, or '.method' when the receiver is a value."""
    receiver: Value | None
    args: tuple[Value, ...]
    kwargs: dict[str, Value]
    facts: Facts
    guessed: bool

    def arg(self, index: int, *names: str) -> Value | None:
        for name in names:
            if name in self.kwargs:
                return self.kwargs[name]
        return self.args[index] if 0 <= index < len(self.args) else None

    def step(self, text: str) -> Step:
        return Step(self.module.file, self.node.lineno, text)


type Listener = Callable[[Call], None]


class WorkLimit(Exception):
    pass


class Engine:
    def __init__(self, project: Project, listener: Listener) -> None:
        self.project = project
        self.listener = listener
        self.notes: list[str] = []
        self.entry: EntryPoint | None = None
        self.work = 0
        self.stack: list[Scope] = []
        self.names: dict[tuple[int, str], Value] = {}
        self.busy: set[tuple[int, str]] = set()
        self.quiet = 0
        self.memo: dict[Any, tuple[Value, bool, Any]] = {}
        self.methods: dict[str, list[tuple[Scope, Scope]]] = {}
        for module in project.modules:
            self._index_methods(module.scope)

    def _index_methods(self, scope: Scope) -> None:
        for cls in scope.classes.values():
            for name, function in cls.functions.items():
                self.methods.setdefault(name, []).append((cls, function))
            self._index_methods(cls)
        for function in scope.functions.values():
            self._index_methods(function)

    # --- entry ---------------------------------------------------------------------------------------

    def run(self, entry: EntryPoint) -> None:
        self.entry = entry
        self.work = 0
        self.stack = [entry.scope]
        self.names.clear()
        self.busy.clear()
        self.memo.clear()
        frame = Frame(entry.scope, None, 0)
        parent = entry.scope.parent
        if parent is not None and isinstance(parent.node, ast.ClassDef):
            frame.owner = Value(ref=Instance(parent))
        state = State({}, {}, tool=entry.name)
        self._bind_entry(entry, state, frame)
        try:
            self.block(entry.scope.node.body, state, frame)
        except WorkLimit:
            self.notes.append(f"{entry.file}: '{entry.name}' is too complex; only part of it was analysed.")
        except RecursionError:
            self.notes.append(f"{entry.file}: '{entry.name}' is nested too deeply; only part was analysed.")

    def _bind_entry(self, entry: EntryPoint, state: State, frame: Frame) -> None:
        node = entry.scope.node
        assert isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef)
        params = _parameters(node)
        if frame.owner is not None and params and not _is_static(node):
            state.env[params[0].arg] = frame.owner
            params = params[1:]
        for index, param in enumerate(params):
            step = Step(entry.file, param.lineno, f"{entry.kind} '{entry.name}' receives '{param.arg}'")
            if entry.lowlevel:
                role = _lowlevel_role(param, index, len(params))
                if role == "name":
                    state.env[param.arg] = Value(props=frozenset({"dispatch"}))
                elif role in ("arguments", "params"):
                    state.env[param.arg] = Value(
                        frozenset({param.arg}), (step,), props=frozenset({role, "root"})
                    )
                continue
            if clean_annotation(param.annotation, entry.scope, self.project):
                state.env[param.arg] = CHOSEN
                continue
            if param is node.args.kwarg:
                state.env[param.arg] = Value(frozenset({param.arg}), (step,), props=frozenset({"root"}))
                continue
            value = Value(frozenset({param.arg}), (step,), lead=True, whole=True)
            annotation = unwrap_annotation(param.annotation)
            model = self._class_of(annotation, entry.scope)
            if model is not None:
                value = replace(value, props=frozenset({"root"}), ref=Instance(model), whole=False)
            elif isinstance(annotation, ast.Name) and annotation.id == "Path":
                value = value.with_props("path", "abs")
            pattern = field_pattern(param.annotation)
            if pattern is not None:
                state.facts[param.arg] = guards.accepted_by(pattern, "search")
            state.env[param.arg] = value

    # --- statements ----------------------------------------------------------------------------------

    def block(self, body: Iterable[ast.stmt], state: State, frame: Frame) -> None:
        for statement in body:
            if not state.alive:
                return
            self.statement(statement, state, frame)

    def statement(self, node: ast.stmt, state: State, frame: Frame) -> None:
        self._tick()
        match node:
            case ast.Expr(value=value):
                self.eval(value, state, frame)
            case ast.Assign(targets=targets, value=value):
                result = self.eval(value, state, frame)
                for target in targets:
                    self.assign(target, result, state, frame)
            case ast.AnnAssign(target=target, value=value, annotation=annotation):
                if value is not None:
                    result = self.eval(value, state, frame)
                    self.assign(target, self._typed(result, annotation, frame.scope), state, frame)
            case ast.AugAssign(target=target, op=op, value=value):
                left = self.eval(target, state, frame)
                right = self.eval(value, state, frame)
                self.assign(target, self._binary(op, left, right), state, frame)
            case ast.Return(value=value):
                result = self.eval(value, state, frame) if value is not None else Value(const=None)
                element_facts = [state.facts.get(x, frozenset()) for x in result.labels if x.endswith("[*]")]
                if element_facts:
                    result = replace(result, facts=result.facts | meet(element_facts))
                frame.exits.append((result, dict(state.facts), state.steered))
                state.alive = False
            case ast.Raise():
                if node.exc is not None:
                    self.eval(node.exc, state, frame)
                state.alive = False
            case ast.If(test=test, body=body, orelse=orelse):
                self._if(test, body, orelse, state, frame)
            case ast.For() | ast.AsyncFor():
                self._for(node, state, frame)
            case ast.While(test=test, body=body, orelse=orelse):
                before = state.copy()
                for _ in range(2):
                    condition = _condition(self.eval(test, state, frame))
                    state.refine(condition.when_true)
                    self.block(body, state, frame)
                    _merge(state, [state, before.copy()], steered=True)
                self.block(orelse, state, frame)
            case ast.With(items=items, body=body) | ast.AsyncWith(items=items, body=body):
                for item in items:
                    result = self.eval(item.context_expr, state, frame)
                    if item.optional_vars is not None:
                        self.assign(item.optional_vars, result, state, frame)
                self.block(body, state, frame)
            case ast.Try() | ast.TryStar():
                self._try(node, state, frame)
            case ast.Match():
                self._match(node, state, frame)
            case ast.Assert(test=test):
                state.refine(self.eval(test, state, frame).when_true)
            case ast.FunctionDef(name=name) | ast.AsyncFunctionDef(name=name):
                scope = _find_function(frame.scope, node)
                if scope is not None:
                    state.env[name] = Value(ref=Bound(scope, env=state.env))
            case ast.Delete(targets=targets):
                for target in targets:
                    if isinstance(target, ast.Name):
                        state.env.pop(target.id, None)
            case ast.Break() | ast.Continue():
                state.alive = False
            case _:
                pass

    def _if(
        self, test: ast.expr, body: list[ast.stmt], orelse: list[ast.stmt], state: State, frame: Frame
    ) -> None:
        condition = _condition(self.eval(test, state, frame))
        truth = _truth(condition)
        asks = condition.tainted or condition.has("asks")
        outer = state.steered
        yes, no = state.copy().refine(condition.when_true), state.copy().refine(condition.when_false)
        yes.steered = no.steered = outer or asks
        tool = self._dispatched_tool(test, state, frame)
        if tool is not None:
            yes.tool = tool
        if truth is not False:
            self.block(body, yes, frame)
        else:
            yes.alive = False
        if truth is not True:
            self.block(orelse, no, frame)
        else:
            no.alive = False
        name = state.tool
        _merge(state, [yes, no], steered=asks)
        state.steered, state.tool = outer, name

    def _dispatched_tool(self, test: ast.expr, state: State, frame: Frame) -> str | None:
        if isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.ops[0], ast.Eq):
            left = self.eval(test.left, state, frame)
            right = self.eval(test.comparators[0], state, frame)
            for one, other in ((left, right), (right, left)):
                if one.has("dispatch") and other.is_text:
                    return str(other.const)
        return None

    def _for(self, node: ast.For | ast.AsyncFor, state: State, frame: Frame) -> None:
        iterable = self.eval(node.iter, state, frame)
        element = _element(iterable)
        if iterable.labels and iterable.items is None:
            # Each element has its own label. Finding one good element says nothing about the others.
            inherited = meet([iterable.facts | state.facts.get(x, frozenset()) for x in iterable.labels])
            element = replace(element, labels=frozenset(f"{x}[*]" for x in iterable.labels), facts=inherited)
            for label in element.labels:
                state.facts.pop(label, None)
        if iterable.has("enumerated"):
            element = Value(items=(CLEAN, element))
        before = state.copy()
        broke = _has_break(node.body)
        for _ in range(2):
            self.assign(node.target, element, state, frame)
            self.block(node.body, state, frame)
            checked = dict(state.facts) if state.alive else {}
            _merge(state, [state, before.copy()], steered=True)
            if iterable.labels and not broke:
                # A loop over an empty list checks nothing, but then there is nothing dangerous in it either.
                for label in iterable.labels:
                    proved = checked.get(label, frozenset()) | checked.get(f"{label}[*]", frozenset())
                    if proved:
                        state.refine({label: proved, f"{label}[*]": proved})
        self.block(node.orelse, state, frame)

    def _try(self, node: ast.Try | ast.TryStar, state: State, frame: Frame) -> None:
        before = state.copy()
        self.block(node.body, state, frame)
        after = state.copy()
        if after.alive:
            self.block(node.orelse, after, frame)
        ends = [after]
        for handler in node.handlers:
            start = before.copy()
            partial = state.copy()
            partial.alive = True
            _merge(start, [before.copy(), partial], steered=True)
            start.alive = True
            if handler.name:
                start.env[handler.name] = CLEAN
            self.block(handler.body, start, frame)
            ends.append(start)
        _merge(state, ends, steered=True)
        if node.finalbody:
            alive, state.alive = state.alive, True
            self.block(node.finalbody, state, frame)
            state.alive = state.alive and alive

    def _match(self, node: ast.Match, state: State, frame: Frame) -> None:
        subject = self.eval(node.subject, state, frame)
        ends: list[State] = []
        name, complete = state.tool, False
        for case in node.cases:
            branch = state.copy()
            branch.steered = state.steered or subject.tainted
            values = _pattern_constants(case.pattern)
            if values is None:
                complete = complete or (case.guard is None and _is_wildcard(case.pattern))
                for captured in ast.walk(case.pattern):
                    if isinstance(captured, ast.MatchAs | ast.MatchStar) and captured.name:
                        branch.env[captured.name] = subject
            else:
                if subject.has("dispatch") and values and isinstance(values[0], str):
                    branch.tool = values[0]
                branch.refine({label: frozenset({guards.ALLOWLIST}) for label in subject.labels})
            if case.guard is not None:
                branch.refine(self.eval(case.guard, branch, frame).when_true)
            self.block(case.body, branch, frame)
            ends.append(branch)
        if not complete:
            ends.append(state.copy())
        outer = state.steered
        _merge(state, ends, steered=subject.tainted)
        state.steered, state.tool = outer, name

    def assign(self, target: ast.expr, value: Value, state: State, frame: Frame) -> None:
        if isinstance(target, ast.Name):
            step = Step(frame.scope.module.file, target.lineno, f"stored in '{target.id}'")
            state.env[target.id] = value.add_step(step) if not value.whole else value
        elif isinstance(target, ast.Tuple | ast.List):
            for index, item in enumerate(target.elts):
                if isinstance(item, ast.Starred):
                    self.assign(item.value, value, state, frame)
                elif value.items is not None and index < len(value.items):
                    self.assign(item, value.items[index], state, frame)
                else:
                    self.assign(item, _element(value), state, frame)
        elif isinstance(target, ast.Attribute):
            owner = self.eval(target.value, state, frame)
            if isinstance(owner.ref, Instance):
                owner.ref.attrs[target.attr] = value
        elif isinstance(target, ast.Subscript) and isinstance(target.value, ast.Name):
            container = state.env.get(target.value.id, CLEAN)
            key = self.eval(target.slice, state, frame)
            if isinstance(container.ref, Table) and key.const is not UNSET:
                entries = tuple(e for e in container.ref.entries if e[0] != key.const)
                table = Table((*entries, (key.const, value)))
                state.env[target.value.id] = replace(join(container, derived([value])), ref=table)
            elif value.labels:
                state.env[target.value.id] = join(container, derived([value]))

    # --- expressions ---------------------------------------------------------------------------------

    def _tick(self) -> None:
        self.work += 1
        if self.work > MAX_WORK:
            raise WorkLimit

    def eval(self, node: ast.expr, state: State, frame: Frame) -> Value:
        self._tick()
        match node:
            case ast.Constant(value=const):
                props = {"ends_sep"} if isinstance(const, str) and const.endswith(("/", "\\")) else set()
                return Value(const=const, props=frozenset(props))
            case ast.Name(id=name):
                return self.lookup(name, state, frame)
            case ast.Attribute():
                return self._attribute(self.eval(node.value, state, frame), node.attr, frame)
            case ast.Call():
                return self._call(node, state, frame)
            case ast.Await(value=value) | ast.Starred(value=value) | ast.YieldFrom(value=value):
                return self.eval(value, state, frame)
            case ast.Yield(value=value):
                return self.eval(value, state, frame) if value is not None else CLEAN
            case ast.JoinedStr(values=values):
                return concat(self.eval(v, state, frame) for v in values)
            case ast.FormattedValue(value=value):
                return _as_text(self.eval(value, state, frame))
            case ast.BinOp(left=left, op=op, right=right):
                return self._binary(op, self.eval(left, state, frame), self.eval(right, state, frame))
            case ast.BoolOp():
                return self._bool(node, state, frame)
            case ast.UnaryOp(op=op, operand=operand):
                asked = _condition(self.eval(operand, state, frame))
                if isinstance(op, ast.Not):
                    truth = _truth(asked)
                    return Value(
                        const=UNSET if truth is None else not truth,
                        props=asked.props & {"config"},
                        when_true=asked.when_false,
                        when_false=asked.when_true,
                    ).with_props(*(["asks"] if asked.labels or asked.has("asks") else []))
                return Value(const=-asked.const) if isinstance(asked.const, int) else CLEAN
            case ast.Compare():
                return self._compare(node, state, frame)
            case ast.IfExp(test=test, body=body, orelse=orelse):
                condition = _condition(self.eval(test, state, frame))
                truth = _truth(condition)
                sides = []
                if truth is not False:
                    sides.append((body, condition.when_true))
                if truth is not True:
                    sides.append((orelse, condition.when_false))
                results = []
                for side, facts in sides:
                    chosen = self.eval(side, state.copy().refine(facts), frame)
                    extra = [facts[label] for label in chosen.labels if label in facts]
                    if len(chosen.labels) == 1 and extra:
                        chosen = replace(chosen, facts=chosen.facts | extra[0])
                    results.append(chosen)
                return join_all(results)
            case ast.List(elts=elts) | ast.Tuple(elts=elts) | ast.Set(elts=elts):
                return self._sequence(elts, state, frame)
            case ast.Dict(keys=keys, values=values):
                entries: list[tuple[Any, Value]] = []
                for key, item in zip(keys, values, strict=True):
                    stored = self.eval(item, state, frame)
                    if key is None:
                        if isinstance(stored.ref, Table):
                            entries += stored.ref.entries
                        else:
                            entries.append((UNSET, stored))
                    else:
                        entries.append((self.eval(key, state, frame).const, stored))
                return replace(derived(v for _, v in entries), ref=Table(tuple(entries)), lead=False)
            case ast.Subscript(value=value, slice=index):
                return self._subscript(self.eval(value, state, frame), index, state, frame)
            case ast.ListComp() | ast.SetComp() | ast.GeneratorExp():
                return self._comprehension(node, node.elt, state, frame)
            case ast.DictComp():
                return replace(self._comprehension(node, node.value, state, frame), items=None)
            case ast.NamedExpr(target=target, value=value):
                result = self.eval(value, state, frame)
                self.assign(target, result, state, frame)
                return result
            case ast.Lambda():
                return Value(ref=(node, dict(state.env)))
            case _:
                return CLEAN

    def _sequence(self, elts: list[ast.expr], state: State, frame: Frame) -> Value:
        items: list[Value] = []
        for elt in elts:
            value = self.eval(elt, state, frame)
            if isinstance(elt, ast.Starred):
                items += value.items if value.items is not None else [value.with_props("splat")]
            else:
                items.append(value)
        return _list_of(items)

    def _bool(self, node: ast.BoolOp, state: State, frame: Frame) -> Value:
        is_and = isinstance(node.op, ast.And)
        local = state.copy()
        values: list[Value] = []
        for part in node.values:
            value = _condition(self.eval(part, local, frame))
            values.append(value)
            local.refine(value.when_true if is_and else value.when_false)
            truth = _truth(value)
            if truth is not None and truth != is_and:
                break
        state.env.update({k: v for k, v in local.env.items() if k not in state.env})
        every = union_maps(*(v.when_true if is_and else v.when_false for v in values))
        some = meet_maps([v.when_false if is_and else v.when_true for v in values])
        truths = [_truth(v) for v in values]
        const: Any = UNSET
        if is_and and False in truths:
            const = False
        elif not is_and and True in truths and not any(v.labels for v in values):
            const = values[truths.index(True)].const
        asks = any(v.labels or v.has("asks") for v in values)
        result = join_all(values) if not (is_and and const is False) else CLEAN
        if not is_and and len(values) == 2 and values[0].labels and not values[1].labels:
            result = replace(values[0], const=UNSET)  # name or "default"
        return replace(
            result,
            const=const,
            props=result.props | ({"asks"} if asks else set()),
            when_true=every if is_and else some,
            when_false=some if is_and else every,
        )

    def _binary(self, op: ast.operator, left: Value, right: Value) -> Value:
        if isinstance(op, ast.Div):
            if left.has("path") or right.has("path") or left.labels or right.labels:
                return _join_path([left, right])
            return CLEAN
        if isinstance(op, ast.Add):
            if left.items is not None or right.items is not None or left.has("unknown_items"):
                a = (
                    left.items
                    if left.items is not None
                    else ((left.with_props("splat"),) if left.labels else ())
                )
                b = (
                    right.items
                    if right.items is not None
                    else ((right.with_props("splat"),) if right.labels else ())
                )
                result = _list_of([*a, *b])
                return result.with_props("unknown_items") if left.has("unknown_items") else result
            return concat([left, right])
        if isinstance(op, ast.Mod) and (left.is_text or left.labels):
            values = right.items if right.items is not None else (right,)
            starts = left.is_text and left.const.startswith("%")
            return concat([*([] if starts else [_piece(left)]), *(_as_text(v) for v in values)])
        return derived([left, right]) if left.labels or right.labels else CLEAN

    def _compare(self, node: ast.Compare, state: State, frame: Frame) -> Value:
        left = self.eval(node.left, state, frame)
        rights = [self.eval(c, state, frame) for c in node.comparators]
        asks = (
            ["asks"]
            if left.labels or left.has("asks") or any(r.labels or r.has("asks") for r in rights)
            else []
        )
        if len(node.ops) != 1:
            return CLEAN.with_props(*asks)
        op, right = node.ops[0], rights[0]
        negative = isinstance(op, ast.NotEq | ast.NotIn | ast.IsNot)
        yes: Facts = {}
        no: Facts = {}
        const: Any = UNSET
        if isinstance(op, ast.Eq | ast.NotEq | ast.Is | ast.IsNot):
            if right.const is None:
                if left.has("answer"):  # a regex match object: None means "no match"
                    yes, no = left.when_false, left.when_true
                elif left.labels:
                    if left.whole:
                        yes = {label: frozenset({guards.EMPTY}) for label in left.labels}
                elif left.const is not UNSET or left.ref is not None:
                    const = left.const is None
            elif left.const is not UNSET and right.const is not UNSET:
                const = left.const == right.const
            elif isinstance(right.const, bool) and (left.when_true or left.when_false):
                yes, no = (
                    (left.when_true, left.when_false) if right.const else (left.when_false, left.when_true)
                )
            else:
                for value, other in ((left, right), (right, left)):
                    if value.labels and not other.labels:
                        fact = guards.ALLOWLIST
                        if value.has("commonpath"):
                            fact = _containment(value)
                        elif value.has("commonprefix"):
                            fact = guards.PREFIX
                        yes = {label: frozenset({fact}) for label in value.labels}
                        if value.has("first") and other.const in ("-", "/"):
                            opposite = guards.NO_DASH if other.const == "-" else guards.NOT_ABSOLUTE
                            no = {label.split("[", 1)[0]: frozenset({opposite}) for label in value.labels}
        elif isinstance(op, ast.In | ast.NotIn):
            if left.labels and not right.labels:
                if right.is_text:
                    # 'c in "0123"' means that c is made of these characters. The opposite proves little.
                    allowed = guards.accepted_by(f"[{re.escape(right.const)}]*", "fullmatch")
                    yes = {label: allowed for label in left.labels}
                    no = {label: frozenset({guards.DENYLIST}) for label in left.labels}
                else:
                    yes = {label: frozenset({guards.ALLOWLIST}) for label in left.labels}
            elif right.has("parents") and not left.labels:
                yes = {label: frozenset({_containment(right)}) for label in right.labels}
            elif right.labels and not left.labels:
                rejected = left.options if left.options is not None else (left.const,)
                texts = [r for r in rejected if isinstance(r, str)]
                facts = guards.rejected_characters(texts) if texts else frozenset({guards.DENYLIST})
                no = {label: facts for label in right.labels}
        if negative:
            yes, no = no, yes
            const = const if const is UNSET else not const
        config = ["config"] if left.has("config") or right.has("config") else []
        return Value(const=const, when_true=yes, when_false=no).with_props(*asks, *config)

    def _subscript(self, value: Value, index: ast.expr, state: State, frame: Frame) -> Value:
        key = CLEAN if isinstance(index, ast.Slice) else self.eval(index, state, frame)
        if isinstance(value.ref, Table):
            if key.const is not UNSET:
                for name, item in value.ref.entries:
                    if name == key.const:
                        return item
            elif any(_callable(v) for _, v in value.ref.entries):
                return Value(ref=value.ref, props=frozenset({"handler_table"}))
        if value.items is not None and isinstance(key.const, int):
            if -len(value.items) <= key.const < len(value.items):
                return value.items[key.const]
        if value.has("root") and key.is_text:
            return self._child(value, key.const)
        if isinstance(value.ref, External) and value.ref.name == "sys.argv":
            return CLEAN
        return self._part(value, index, key, state) if value.labels else CLEAN

    def _part(self, value: Value, index: ast.expr, key: Value, state: State) -> Value:
        """x[0] or x[1:]. It gets its own label, so that checking a part never clears the whole."""
        suffix = f"[{ast.unparse(index)[:20]}]"
        known_facts = [value.facts | state.facts.get(label, frozenset()) for label in value.labels]
        part = replace(
            _element(value),
            labels=frozenset(label.split("[", 1)[0] + suffix for label in value.labels),
            facts=meet(known_facts),
            whole=False,
            options=None,
        )
        if key.const == 0 and not isinstance(key.const, bool):
            part = part.with_props("first")
        return part

    def _child(self, root: Value, name: str) -> Value:
        """One field of a request object. Each field is tracked as its own parameter."""
        if root.has("params"):
            if name == "name":
                return Value(props=frozenset({"dispatch"}))
            if name == "arguments":
                return replace(root, props=(root.props - {"params"}) | {"arguments"})
            return CLEAN
        step = root.trace[0] if root.trace else None
        trace: tuple[Step, ...] = (
            (replace(step, text=step.text.replace("'arguments'", f"'{name}'")),) if step else ()
        )
        if step and trace[0].text == step.text:
            trace = (step, Step(step.file, step.line, f"field '{name}' is read"))
        return Value(frozenset({name}), trace, facts=root.facts, lead=True, whole=True)

    def _comprehension(
        self,
        node: ast.ListComp | ast.SetComp | ast.GeneratorExp | ast.DictComp,
        elt: ast.expr,
        state: State,
        frame: Frame,
    ) -> Value:
        local = state.copy()
        source: Value = CLEAN
        proved: Facts = {}
        single = len(node.generators) == 1 and not node.generators[0].ifs
        fixed: tuple[Value, ...] | None = None
        for generator in node.generators:
            source = self.eval(generator.iter, local, frame)
            self.assign(generator.target, _element(source), local, frame)
            for test in generator.ifs:
                condition = self.eval(test, local, frame)
                proved = union_maps(proved, condition.when_true)
                local.refine(condition.when_true)
            if source.items is not None and single and len(source.items) <= 30:
                fixed = source.items
        if fixed is not None:
            results = []
            for item in fixed:
                self.assign(node.generators[0].target, item, local, frame)
                results.append(self.eval(elt, local, frame))
            listed = _list_of(results)
            return replace(
                listed,
                when_true=join_all(results).when_true
                if not results
                else meet_maps([r.when_true for r in results]),
                when_false=union_maps(*(r.when_false for r in results)),
                props=listed.props | {"each"},
            )
        value = self.eval(elt, local, frame)
        extra = frozenset(f for label in value.labels for f in proved.get(label, ()))
        result = replace(value, facts=value.facts | extra, whole=False, items=None, const=UNSET, options=None)
        over = ["over_caller"] if source.labels else []
        return result.with_props("each", *over, *(["splat"] if value.labels else []))

    # --- names and attributes ------------------------------------------------------------------------

    def lookup(self, name: str, state: State | None, frame: Frame) -> Value:
        if state is not None and name in state.env:
            return state.env[name]
        if frame.closure is not None and name in frame.closure:
            return frame.closure[name]
        scope: Scope | None = frame.scope
        while scope is not None:
            if not isinstance(scope.node, ast.ClassDef) or scope is frame.scope:
                found = self.resolve(name, scope)
                if found is not None:
                    return found
            scope = scope.parent
        return Value(ref=External(f"builtins.{name}"))

    def resolve(self, name: str, scope: Scope) -> Value | None:
        """What a name means in a scope, without running the scope."""
        key = (id(scope), name)
        if key in self.names:
            return self.names[key]
        if key in self.busy:
            return CLEAN
        self.busy.add(key)
        try:
            value = self._resolve(name, scope)
        finally:
            self.busy.discard(key)
        if value is not None:
            self.names[key] = value
        return value

    def _resolve(self, name: str, scope: Scope) -> Value | None:
        if name in scope.functions:
            return Value(ref=Bound(scope.functions[name]))
        if name in scope.classes:
            return Value(ref=scope.classes[name])
        if name in scope.imports:
            return self._import(*scope.imports[name], scope.module)
        if name in scope.assigns:
            self.quiet += 1
            try:
                value = self.eval(scope.assigns[name], State({}, {}), Frame(scope, None, MAX_DEPTH - 3))
            finally:
                self.quiet -= 1
            if name in scope.annotations:
                value = self._typed(value, scope.annotations[name], scope)
            return replace(value.with_props("config"), when_true={}, when_false={})
        if name in scope.annotations:
            return self._typed(CLEAN, scope.annotations[name], scope)
        if isinstance(scope.node, ast.FunctionDef | ast.AsyncFunctionDef):
            for param in _parameters(scope.node):
                if param.arg == name:
                    return self._typed(CLEAN, param.annotation, scope)
        return None

    def _import(self, module: str, attribute: str | None, importer: Module) -> Value:
        target = self.project.find_module(module, importer)
        if attribute is None:
            local = target is not None and module.split(".")[0] not in known.STANDARD
            return Value(ref=target if local else External(module))
        if target is not None and module.split(".")[0] not in known.STANDARD:
            found = self.resolve(attribute, target.scope)
            if found is not None:
                return found
        nested = module + ("" if module.endswith(".") else ".") + attribute
        inner = self.project.find_module(nested, importer)
        if inner is not None and module.split(".")[0] not in known.STANDARD:
            return Value(ref=inner)
        return Value(ref=External(nested.lstrip(".")))

    def _class_of(self, annotation: ast.expr | None, scope: Scope) -> Scope | None:
        annotation = unwrap_annotation(annotation)
        if isinstance(annotation, ast.Name | ast.Attribute):
            try:
                ref = self.eval(annotation, State({}, {}), Frame(scope, None, MAX_DEPTH)).ref
            except WorkLimit:
                return None
            if isinstance(ref, Scope) and isinstance(ref.node, ast.ClassDef):
                return ref
        return None

    def _typed(self, value: Value, annotation: ast.expr | None, scope: Scope) -> Value:
        """Use an annotation to learn which project class or library type a value has."""
        if annotation is None or value.ref is not None:
            return value
        cls = self._class_of(annotation, scope)
        if cls is not None:
            return replace(value, ref=Instance(cls))
        inner = unwrap_annotation(annotation)
        if isinstance(inner, ast.Name | ast.Attribute) and not value.labels:
            ref = self.eval(inner, State({}, {}), Frame(scope, None, MAX_DEPTH)).ref
            if isinstance(ref, External) and not ref.name.startswith("builtins."):
                return replace(value, ref=External(ref.name + "()"))
        return value

    def _attribute(self, value: Value, name: str, frame: Frame) -> Value:
        ref = value.ref
        if isinstance(ref, Module):
            return self.resolve(name, ref.scope) or CLEAN
        if isinstance(ref, External):
            full = f"{ref.name}.{name}"
            if full in known.SEPARATOR_NAMES:
                return Value(const="/", props=frozenset({"ends_sep"}))
            if value.labels:
                return Value(value.labels, value.trace, value.facts, props=value.props, ref=External(full))
            return Value(ref=External(full))
        if isinstance(ref, Scope) and isinstance(ref.node, ast.ClassDef):
            method = self._method(ref, name)
            if method is not None:
                return Value(ref=Bound(method))
            return self.resolve(name, ref) or CLEAN
        if isinstance(ref, Instance):
            if name in ref.attrs:
                return ref.attrs[name]
            method = self._method(ref.scope, name)
            if method is not None:
                bound = Value(ref=Bound(method, value))
                if _has_decorator(method.node, "property", "cached_property"):
                    return self.call(bound, (), {}, None, State({}, {}), frame)
                return bound
            if value.has("root"):
                annotation = ref.scope.annotations.get(name)
                if annotation is None and name in known.MODEL_METHODS:
                    return Value(ref=Method(value, name))
                if clean_annotation(annotation, ref.scope, self.project):
                    return CHOSEN
                child = self._child(value, name)
                pattern = field_pattern(annotation) or field_pattern(ref.scope.assigns.get(name))
                if pattern is not None:
                    child = replace(child, facts=child.facts | guards.accepted_by(pattern, "search"))
                if _has_validator(ref.scope, name):
                    child = child.with_fact(guards.unknown_guard("a model validator"))
                return child
            attribute = self._instance_attribute(ref, name)
            return attribute if attribute is not None else Value(ref=Method(value, name))
        if value.has("root") and name in ("arguments", "name") and value.has("params"):
            return self._child(value, name)
        if value.labels and name in known.PATH_PARTS:
            if name in ("name", "stem"):
                return replace(value, facts=value.facts | {guards.FILE_NAME}, whole=False, props=frozenset())
            return replace(value, whole=False, props=value.props | ({name} & {"parts", "parents"}))
        if value.labels and value.has("via_unknown"):
            # A field of an object we know nothing about, such as parse(x).filename, may hold the parameter.
            return replace(derived([value], "via_unknown"), ref=Method(value, name))
        return Value(ref=Method(value, name))

    def _instance_attribute(self, instance: Instance, name: str) -> Value | None:
        """Find 'self.name = ...' in the constructor when the object was not built in view."""
        for cls in self._bases(instance.scope):
            if name in cls.annotations or name in cls.assigns:
                found = self.resolve(name, cls)
                if found is not None and (found.ref is not None or found.const is not UNSET):
                    return found
            init = cls.functions.get("__init__")
            if init is None:
                continue
            for node in ast.walk(init.node):
                targets: list[ast.expr] = []
                if isinstance(node, ast.Assign):
                    targets, expression, annotation = node.targets, node.value, None
                elif isinstance(node, ast.AnnAssign) and node.value is not None:
                    targets, expression, annotation = [node.target], node.value, node.annotation
                for target in targets:
                    if isinstance(target, ast.Attribute) and target.attr == name:
                        key = (id(instance.scope), "self." + name)
                        if key in self.busy:
                            return CLEAN
                        self.busy.add(key)
                        self.quiet += 1
                        try:
                            env = {_parameters(init.node)[0].arg: Value(ref=instance)}  # type: ignore[arg-type]
                            value = self.eval(expression, State(env, {}), Frame(init, None, MAX_DEPTH - 3))
                            value = self._typed(value, annotation, init)
                        finally:
                            self.quiet -= 1
                            self.busy.discard(key)
                        value = replace(value.with_props("config"), when_true={}, when_false={})
                        instance.attrs[name] = value
                        return value
        return None

    def _bases(self, cls: Scope) -> list[Scope]:
        found: list[Scope] = []
        queue = [cls]
        while queue and len(found) < 64:
            current = queue.pop(0)
            if current in found or not isinstance(current.node, ast.ClassDef):
                continue
            found.append(current)
            for base in current.node.bases:
                if isinstance(base, ast.Name | ast.Attribute):
                    ref = self.eval(
                        base, State({}, {}), Frame(current.parent or current, None, MAX_DEPTH)
                    ).ref
                    if isinstance(ref, Scope):
                        queue.append(ref)
        return found

    def _method(self, cls: Scope, name: str) -> Scope | None:
        for base in self._bases(cls):
            if name in base.functions:
                return base.functions[name]
        return None

    # --- calls ---------------------------------------------------------------------------------------

    def _call(self, node: ast.Call, state: State, frame: Frame) -> Value:
        func = self.eval(node.func, state, frame)
        args: list[Value] = []
        for arg in node.args:
            value = self.eval(arg, state, frame)
            if isinstance(arg, ast.Starred):
                args += value.items if value.items is not None else [value.with_props("splat")]
            else:
                args.append(value)
        kwargs: dict[str, Value] = {}
        for keyword in node.keywords:
            value = self.eval(keyword.value, state, frame)
            if keyword.arg is not None:
                kwargs[keyword.arg] = value
            elif isinstance(value.ref, Table):
                kwargs.update({str(k): v for k, v in value.ref.entries if isinstance(k, str)})
            elif value.labels:
                kwargs["**"] = value
        result = self.call(func, tuple(args), kwargs, node, state, frame)
        self._mutate(node, args, state)
        return result

    def _mutate(self, node: ast.Call, args: list[Value], state: State) -> None:
        """Model list.append and similar calls on a local variable."""
        func = node.func
        if not (isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name) and args):
            return
        name = func.value.id
        current = state.env.get(name)
        if current is None:
            return
        # The list keeps what was proved about each element at the moment it was added.
        args = [
            replace(a, facts=a.facts | meet([state.facts.get(x, frozenset()) for x in a.labels]))
            if a.labels
            else a
            for a in args
        ]
        if func.attr in ("append", "add") and (current.items is not None or args[0].labels):
            state.env[name] = self._binary(ast.Add(), _listish(current), _list_of(args[:1]))
        elif func.attr == "extend" and (current.items is not None or args[0].labels):
            state.env[name] = self._binary(ast.Add(), _listish(current), args[0])
        elif func.attr == "insert" and len(args) > 1 and args[1].labels:
            items = list(current.items or ())
            position = args[0].const if isinstance(args[0].const, int) else len(items)
            items.insert(position, args[1])
            state.env[name] = _list_of(items)

    def call(
        self,
        func: Value,
        args: tuple[Value, ...],
        kwargs: dict[str, Value],
        node: ast.Call | None,
        state: State,
        frame: Frame,
    ) -> Value:
        ref = func.ref
        if isinstance(ref, Partial):
            return self.call(ref.func, (*ref.args, *args), {**dict(ref.kwargs), **kwargs}, node, state, frame)
        if isinstance(ref, Bound):
            return self._invoke(ref, args, kwargs, node, state, frame)
        if isinstance(ref, Scope):
            return self._construct(ref, args, kwargs, node, state, frame)
        if isinstance(ref, tuple) and isinstance(ref[0], ast.Lambda):
            return self._lambda(ref[0], ref[1], args, state, frame)
        if isinstance(ref, Table) and func.has("handler_table"):
            results = []
            outer = state.tool
            for name, handler in ref.entries:
                if _callable(handler):
                    branch = state.copy()
                    branch.tool = name if isinstance(name, str) else outer
                    results.append(self.call(handler, args, kwargs, node, branch, frame))
            return join_all(results)
        if isinstance(ref, External):
            return self._external(ref.name, args, kwargs, node, state, frame)
        if isinstance(ref, Method):
            return self._value_method(ref.receiver, ref.name, args, kwargs, node, state, frame)
        return derived([func, *args, *kwargs.values()], "via_unknown")

    def _offer(
        self,
        name: str,
        receiver: Value | None,
        args: tuple[Value, ...],
        kwargs: dict[str, Value],
        node: ast.Call | None,
        state: State,
        frame: Frame,
    ) -> None:
        if node is None or self.quiet or self.entry is None:
            return
        self.listener(
            Call(
                self.entry,
                state.tool or self.entry.name,
                frame.scope.module,
                node,
                name,
                receiver,
                args,
                kwargs,
                state.facts,
                frame.guessed,
            )
        )

    def _external(
        self,
        name: str,
        args: tuple[Value, ...],
        kwargs: dict[str, Value],
        node: ast.Call | None,
        state: State,
        frame: Frame,
    ) -> Value:
        self._offer(name, None, args, kwargs, node, state, frame)
        name = name.removeprefix("builtins.")
        first = args[0] if args else CLEAN
        everything = [*args, *kwargs.values()]
        if name in known.THREAD_WRAPPERS and args:
            return self.call(first, args[1:], kwargs, node, state, frame)
        if name.endswith("partial") and args:
            return Value(ref=Partial(first, args[1:], tuple(kwargs.items())))
        if name in known.EXITS:
            state.alive = False
            return CLEAN
        if name == "shlex.quote":
            return replace(first, facts=first.facts | {guards.QUOTED}, whole=False)
        if name == "shlex.split":
            return replace(first, props=first.props | {"argv"}, items=None, const=UNSET)
        if name == "shlex.join":
            return replace(derived(everything), facts=frozenset({guards.QUOTED}))
        if name in ("os.path.join", "posixpath.join", "ntpath.join"):
            return _join_path(list(args))
        if name.startswith("pathlib.") and name.rsplit(".", 1)[1] in known.PATH_CLASSES:
            if not args:
                return Value(props=frozenset({"path"}))
            return _join_path(list(args)).with_props("path")
        if name in known.PATH_TRANSFORMS and args:
            props = first.props - {"parts"}
            if name.endswith("realpath"):
                props |= {"resolved", "path", "rooted"}
            elif name.endswith("abspath"):
                props |= {"normalized", "path", "rooted"}
            elif name.endswith("normpath"):
                props |= {"normalized", "path"}
            elif name.endswith("basename"):
                return Value(first.labels, first.trace, first.facts | {guards.FILE_NAME}, lead=first.lead)
            return replace(first, props=props - {"ends_sep"}, whole=False, const=UNSET)
        if name in ("os.path.commonpath", "os.path.commonprefix"):
            merged = derived(first.items or [first])
            dirty = [v for v in (first.items or (first,)) if v.labels]
            for prop in ("resolved", "normalized"):
                if dirty and all(v.has(prop) for v in dirty):
                    merged = merged.with_props(prop)
            return merged.with_props(name.rsplit(".", 1)[1])
        if name == "os.path.relpath":
            return replace(first, props=(first.props - {"rooted"}) | {"relpath"})
        if name == "os.path.isabs":
            return _question(first, no=guards.NOT_ABSOLUTE)
        if name.startswith("re."):
            return self._regex(name[3:], args)
        if name == "secure_filename" or name.endswith(".secure_filename"):
            return replace(first, facts=first.facts | {guards.FILE_NAME, guards.NO_DASH}, whole=False)
        if name in ("any", "all") and args:
            if first.when_true or first.when_false:
                # any() being true, or all() being false, only describes one of the caller's elements.
                one = first.has("over_caller")
                return Value(
                    when_true={} if one and name == "any" else first.when_true,
                    when_false={} if one and name == "all" else first.when_false,
                ).with_props("asks")
            return CLEAN.with_props(*(["asks"] if first.labels else []))
        if name in known.TEXT_CASTS:
            return _as_text(first) if args else Value(const="")
        if name in ("set", "frozenset") and first.is_text and first.const:
            return first
        if name in ("list", "tuple", "sorted", "set", "reversed", "iter", "frozenset"):
            return replace(first, whole=False) if args else Value(items=())
        if name in ("next", "max", "min"):
            return _element(first) if len(args) == 1 else join_all(args)
        if name == "enumerate":
            return replace(first, props=first.props | {"enumerated"})
        if name in ("zip", "map", "filter"):
            if name != "zip" and args and _callable(first):
                return self.call(first, (_element(args[-1]),), {}, node, state, frame).with_props("splat")
            return derived(args)
        if name == "getattr" and len(args) >= 2 and args[1].is_text:
            found = self._attribute(first, args[1].const, frame)
            if found.labels and first.has("via_unknown"):
                found = found.with_props("via_unknown")
            return found
        if name in ("typing.cast", "cast") and len(args) == 2:
            return args[1]
        if name == "bool" and args:
            return replace(first, labels=frozenset(), trace=(), const=UNSET).with_props("asks")
        if name in known.CLEANERS or name.startswith(known.CLEAN_PREFIXES):
            return CLEAN
        if name in ("json.loads", "copy.copy", "copy.deepcopy", "json.dumps", "urllib.parse.unquote"):
            return replace(derived([first]), props=first.props, lead=name != "json.dumps")
        if name in known.OBJECTS or name[:1].isupper() or name.rsplit(".", 1)[-1][:1].isupper():
            result = derived(everything, "via_unknown")
            return replace(result, ref=External(name + "()"))
        self._note_validator(name, everything, state)
        return derived(everything, "via_unknown")

    def _note_validator(self, name: str, values: Iterable[Value], state: State) -> None:
        short = name.rsplit(".", 1)[-1]
        if not VALIDATOR.search(short):
            return
        fact = frozenset({guards.unknown_guard(short)})
        state.refine({label: fact for value in values for label in value.labels})

    def _regex(self, how: str, args: tuple[Value, ...]) -> Value:
        pattern = args[0].const if args else UNSET
        if not isinstance(pattern, str):
            subject = args[-1] if args else CLEAN
            fact = guards.unknown_guard("a regular expression")
            facts = {label: frozenset({fact}) for label in subject.labels}
            if how in ("sub", "subn") and len(args) > 2:
                return replace(args[2], facts=args[2].facts | {fact}, whole=False)
            return Value(when_true=facts, when_false=facts, props=frozenset({"answer", "asks"}))
        if how == "compile":
            return Value(ref=Regex(pattern))
        if how == "sub" and len(args) > 2:
            subject = args[2]
            return replace(
                subject,
                facts=subject.facts | guards.substituted(pattern, args[1].const),
                whole=False,
                props=subject.props - {"resolved", "normalized"},
            )
        if how in ("match", "fullmatch", "search") and len(args) > 1:
            labels = args[1].labels
            yes = guards.accepted_by(pattern, how)
            no = guards.rejected_by(pattern) if how == "search" else frozenset({guards.DENYLIST})
            return Value(
                props=frozenset({"answer", "asks"} if labels else {"answer"}),
                when_true={label: yes for label in labels},
                when_false={label: no for label in labels},
            )
        if how in ("escape", "split", "findall") and len(args) > 1:
            return replace(derived(args[1:]), whole=False)
        return CLEAN

    def _value_method(
        self,
        receiver: Value,
        name: str,
        args: tuple[Value, ...],
        kwargs: dict[str, Value],
        node: ast.Call | None,
        state: State,
        frame: Frame,
    ) -> Value:
        first = args[0] if args else CLEAN
        if isinstance(receiver.ref, Regex):
            return self._regex(name, (Value(const=receiver.ref.pattern), *args))
        if name == "run_in_executor" and len(args) >= 2:
            return self.call(args[1], args[2:], kwargs, node, state, frame)
        if name in ("run_sync", "submit") and _callable(first):
            return self.call(first, args[1:], kwargs, node, state, frame)
        self._offer("." + name, receiver, args, kwargs, node, state, frame)
        if name == "get" and isinstance(receiver.ref, Table):
            for key, item in receiver.ref.entries:
                if first.const is not UNSET and key == first.const:
                    return item
            if any(_callable(v) for _, v in receiver.ref.entries):
                return Value(ref=receiver.ref, props=frozenset({"handler_table"}))
        if receiver.has("root"):
            if name in ("get", "pop") and first.is_text:
                return self._child(receiver, first.const)
            if name in known.MODEL_METHODS or name == "copy":
                return replace(receiver, ref=None)
        if name in ("startswith", "endswith"):
            return self._startswith(receiver, first) if name == "startswith" and receiver.labels else CLEAN
        if receiver.labels:
            if name in known.TEXT_QUESTIONS:
                return _question(receiver, yes=guards.SIMPLE_TEXT)
            if name in ("is_relative_to", "relative_to"):
                if first.labels:
                    return receiver
                fact = _containment(receiver)
                if name == "is_relative_to":
                    return _question(receiver, yes=fact)
                state.refine({label: frozenset({fact}) for label in receiver.labels})
                return replace(receiver, whole=False)
            if name == "is_absolute":
                return _question(receiver, no=guards.NOT_ABSOLUTE)
            if name == "resolve":
                return replace(
                    receiver,
                    props=(receiver.props | {"resolved", "path", "rooted"}) - {"ends_sep"},
                    whole=False,
                )
            if name == "absolute":
                return replace(receiver, whole=False)
            if name in ("joinpath", "with_name", "with_stem"):
                return _join_path([receiver, *args])
            if name == "replace" and len(args) == 2:
                return _replaced(receiver, first, args[1])
            if name in ("lstrip", "strip") and first.is_text:
                facts = set(receiver.facts)
                if "-" in first.const:
                    facts.add(guards.NO_DASH)
                if "/" in first.const:
                    facts.add(guards.NOT_ABSOLUTE)
                return replace(receiver, facts=frozenset(facts), whole=False)
            if name in known.TEXT_KEEPERS:
                return replace(receiver, props=receiver.props - {"ends_sep"})
            if name in ("split", "rsplit", "splitlines", "partition", "rpartition"):
                return replace(receiver, props=receiver.props | {"argv"}, whole=receiver.whole, const=UNSET)
            if name in (
                "is_file",
                "is_dir",
                "exists",
                "stat",
                "count",
                "index",
                "find",
                "is_symlink",
                "match",
            ):
                return CLEAN
            if name in ("items", "values", "keys", "copy", "pop", "get"):
                return replace(receiver, whole=False)
        elif name in ("joinpath",):
            return _join_path([receiver, *args])
        if name == "resolve" and not receiver.labels:
            return replace(receiver, props=receiver.props | {"path"})
        if name == "format" and (receiver.is_text or receiver.labels):
            starts = receiver.is_text and receiver.const.startswith("{")
            texts = [_as_text(v) for v in [*args, *kwargs.values()]]
            return concat([*([] if starts else [_piece(receiver)]), *texts])
        if name == "join" and args and not receiver.labels:
            if first.items is not None:
                pieces: list[Value] = []
                for index, item in enumerate(first.items):
                    pieces += [receiver, item] if index and receiver.const != "" else [item]
                return concat(_as_text(p) for p in pieces)
            return replace(first, whole=False, props=first.props - {"splat", "argv"})
        if receiver.ref is None and not receiver.labels and not receiver.is_text:
            candidates = self.methods.get(name, [])
            if len(candidates) == 1 and name not in known.COMMON_METHODS and any(a.labels for a in args):
                cls, method = candidates[0]
                guess = replace(frame, guessed=True, exits=[])
                bound = Bound(method, Value(ref=Instance(cls)))
                return self._invoke(bound, args, kwargs, node, state, guess)
        if name in known.CLEAN_METHODS:
            return CLEAN
        self._note_validator(name, [*args, *kwargs.values()], state)
        return derived([receiver, *args, *kwargs.values()], "via_unknown")

    def _startswith(self, value: Value, prefix: Value) -> Value:
        if prefix.labels:
            return CLEAN
        texts = [prefix.const] if prefix.is_text else [i.const for i in prefix.items or () if i.is_text]
        if texts and all(t.startswith("-") and len(t) == 1 for t in texts):
            return _question(value, no=guards.NO_DASH)
        if value.has("relpath") and ".." in texts:
            return _question(value, no=_containment(value))
        looks_like_path = value.props & {"path", "resolved", "normalized", "abs"}
        if texts and "/" in texts and not value.props & {"resolved", "normalized"}:
            return _question(value, no=guards.NOT_ABSOLUTE)
        if texts and not looks_like_path and not any("/" in t or "\\" in t for t in texts):
            yes = {guards.START_ONLY} | ({guards.NO_DASH} if all(t[:1] != "-" for t in texts) else set())
            return Value(
                when_true={label: frozenset(yes) for label in value.labels}, props=frozenset({"asks"})
            )
        fact = _containment(value)
        if fact is guards.CONTAINED or fact is guards.SYMLINK:
            ends = prefix.has("ends_sep") or (bool(texts) and all(t.endswith(("/", "\\")) for t in texts))
            if not ends:
                fact = guards.PREFIX
        return _question(value, yes=fact)

    # --- project functions ---------------------------------------------------------------------------

    def _lambda(
        self, node: ast.Lambda, env: dict[str, Value], args: tuple[Value, ...], state: State, frame: Frame
    ) -> Value:
        local = state.copy()
        local.env = {**state.env, **env}
        for param, value in zip([*node.args.posonlyargs, *node.args.args], args, strict=False):
            local.env[param.arg] = value
        return self.eval(node.body, local, frame)

    def _construct(
        self,
        cls: Scope,
        args: tuple[Value, ...],
        kwargs: dict[str, Value],
        node: ast.Call | None,
        state: State,
        frame: Frame,
    ) -> Value:
        instance = Instance(cls)
        spread = kwargs.get("**")
        if spread is not None and spread.has("root"):
            return replace(spread, ref=instance, props=frozenset({"root", "arguments"}))
        value = Value(ref=instance)
        init = self._method(cls, "__init__")
        if init is not None:
            self._invoke(Bound(init, value), args, kwargs, node, state, frame)
        else:
            fields = [name for base in reversed(self._bases(cls)) for name in base.annotations]
            instance.attrs.update(zip(fields, args, strict=False))
            instance.attrs.update(kwargs)
        return value

    def _invoke(
        self,
        bound: Bound,
        args: tuple[Value, ...],
        kwargs: dict[str, Value],
        node: ast.Call | None,
        state: State,
        frame: Frame,
    ) -> Value:
        scope = bound.scope
        function = scope.node
        if not isinstance(function, ast.FunctionDef | ast.AsyncFunctionDef):
            return CLEAN
        if frame.depth >= MAX_DEPTH or self.stack.count(scope) > 1:
            return derived([*args, *kwargs.values()], "via_unknown")
        carried = [*args, *kwargs.values(), *([bound.owner] if bound.owner else [])]
        if not any(_carries(v) for v in [*carried, *(bound.env or {}).values()]):
            return self._invoke_clean(bound, args, kwargs, node, state, frame)
        return self._enter(bound, function, args, kwargs, node, state, frame, frame.depth + 1)

    def _invoke_clean(
        self,
        bound: Bound,
        args: tuple[Value, ...],
        kwargs: dict[str, Value],
        node: ast.Call | None,
        state: State,
        frame: Frame,
    ) -> Value:
        """No caller value goes in, so only the kind of result matters. Look briefly and remember it."""
        given = [*((str(i), a) for i, a in enumerate(args)), *sorted(kwargs.items())]
        owner = bound.owner.ref if bound.owner else None
        key = (
            id(bound.scope),
            id(owner),
            tuple((n, repr(v.const), id(v.ref) if v.ref else 0) for n, v in given),
        )
        if key not in self.memo:
            function = bound.scope.node
            assert isinstance(function, ast.FunctionDef | ast.AsyncFunctionDef)
            local = State({}, {})
            depth = max(frame.depth + 1, MAX_DEPTH - 2)
            result = self._enter(bound, function, args, kwargs, node, local, frame, depth)
            self.memo[key] = (result, local.alive, (owner, args, kwargs))
        result, alive, _ = self.memo[key]
        state.alive = state.alive and alive
        return result

    def _enter(
        self,
        bound: Bound,
        function: FunctionNode,
        args: tuple[Value, ...],
        kwargs: dict[str, Value],
        node: ast.Call | None,
        state: State,
        frame: Frame,
        depth: int,
    ) -> Value:
        scope = bound.scope
        inner = Frame(scope, bound.owner, depth, bound.env, guessed=frame.guessed)
        env = self._bind(bound, function, args, kwargs, node, inner, frame)
        local = State(env, dict(state.facts), tool=state.tool, steered=False)
        self.stack.append(scope)
        try:
            self.block(function.body, local, inner)
        finally:
            self.stack.pop()
        if local.alive:
            inner.exits.append((Value(const=None), dict(local.facts), False))
        if not inner.exits:
            state.alive = False
            return CLEAN
        result = self._leave(scope, inner, args, kwargs, state)
        if function.returns is not None and isinstance(result.ref, Method | External | None):
            # The object came from code we cannot follow, but the declared type names a project class.
            declared = self._typed(replace(result, ref=None), function.returns, scope)
            if isinstance(declared.ref, Instance):
                return declared
        return result

    def _leave(
        self, scope: Scope, inner: Frame, args: tuple[Value, ...], kwargs: dict[str, Value], state: State
    ) -> Value:
        # What was learned about one loop element is not true for the next loop, so it stays inside.
        inner.exits = [
            (
                replace(v, when_true=_lasting(v.when_true), when_false=_lasting(v.when_false)),
                {**_lasting(f), **{k: x for k, x in state.facts.items() if k.endswith("[*]")}},
                steered,
            )
            for v, f, steered in inner.exits
        ]
        answers = any(value.const is False for value, _, _ in inner.exits) or all(
            value.when_true or value.when_false for value, _, _ in inner.exits
        )
        configured = not answers and not any(steered for _, _, steered in inner.exits)
        result = join_all(value for value, _, _ in inner.exits)
        yes = [union_maps(f, v.when_true) for v, f, _ in inner.exits if _truth(v) is not False]
        no = [union_maps(f, v.when_false) for v, f, _ in inner.exits if _truth(v) is not True]
        before = state.facts
        state.facts = union_maps(before, meet_maps([f for _, f, _ in inner.exits], configured))
        when_true, when_false = meet_maps(yes, not answers), meet_maps(no)
        name = scope.name
        if VALIDATOR.search(name):
            labels = {x for v in (*args, *kwargs.values()) for x in v.labels}
            learned = union_maps(state.facts, when_true, when_false)
            fact = guards.unknown_guard(name)
            for label in labels:
                if learned.get(label, frozenset()) == before.get(label, frozenset()):
                    result_facts = frozenset(result.facts) if label in result.labels else frozenset()
                    if not result_facts:
                        state.facts[label] = state.facts.get(label, frozenset()) | {fact}
        kept = result.props - {"asks", "answer"}
        return replace(result, props=kept, when_true=when_true, when_false=when_false)

    def _bind(
        self,
        bound: Bound,
        function: FunctionNode,
        args: tuple[Value, ...],
        kwargs: dict[str, Value],
        node: ast.Call | None,
        inner: Frame,
        caller: Frame,
    ) -> dict[str, Value]:
        env: dict[str, Value] = {}
        spec = function.args
        positional = [*spec.posonlyargs, *spec.args]
        if bound.owner is not None and positional and not _is_static(function):
            env[positional[0].arg] = bound.owner
            positional = positional[1:]
        elif (
            bound.owner is None
            and positional
            and isinstance(getattr(bound.scope.parent, "node", None), ast.ClassDef)
        ):
            if _has_decorator(function, "classmethod"):
                env[positional[0].arg] = Value(ref=bound.scope.parent)
                positional = positional[1:]
        line = node.lineno if node is not None else function.lineno
        step = Step(caller.scope.module.file, line, f"passed to {function.name}()")
        spread = kwargs.get("**")
        splat = next((a for a in args if a.has("splat")), None)
        for index, param in enumerate([*positional, *spec.kwonlyargs]):
            keyword_only = index >= len(positional)
            if param.arg in kwargs:
                value = kwargs[param.arg]
            elif not keyword_only and index < len(args) and not args[index].has("splat"):
                value = args[index]
            elif spread is not None:
                value = self._child(spread, param.arg) if spread.has("root") else replace(spread, whole=False)
            elif splat is not None and not keyword_only:
                value = replace(splat, props=splat.props - {"splat"})
            else:
                value = self._default(function, param, inner)
            env[param.arg] = self._typed(value.add_step(step), param.annotation, bound.scope)
        if spec.vararg is not None:
            env[spec.vararg.arg] = _list_of([a.add_step(step) for a in args[len(positional) :]])
        if spec.kwarg is not None:
            names = {p.arg for p in (*positional, *spec.kwonlyargs)}
            rest = [(k, v) for k, v in kwargs.items() if k not in names and k != "**"]
            env[spec.kwarg.arg] = (
                spread if spread is not None else replace(derived(v for _, v in rest), ref=Table(tuple(rest)))
            )
        return env

    def _default(self, function: FunctionNode, param: ast.arg, inner: Frame) -> Value:
        spec = function.args
        positional = [*spec.posonlyargs, *spec.args]
        expression: ast.expr | None = None
        if param in positional:
            offset = positional.index(param) - (len(positional) - len(spec.defaults))
            expression = spec.defaults[offset] if offset >= 0 else None
        elif param in spec.kwonlyargs:
            expression = spec.kw_defaults[spec.kwonlyargs.index(param)]
        if expression is None:
            return CLEAN
        return self.eval(expression, State({}, {}), replace(inner, exits=[]))


# --- helpers -------------------------------------------------------------------------------------------


CHOSEN = Value(props=frozenset({"asks"}))
"""A caller's number, flag or fixed choice. Harmless as text, but it lets the caller choose a branch."""


def _merge(target: State, sides: list[State], steered: bool) -> None:
    living = [s for s in sides if s.alive]
    if not living:
        target.alive = False
        return
    target.alive = True
    if len(living) == 1:
        target.env, target.facts = living[0].env, living[0].facts
        return
    env: dict[str, Value] = {}
    for name in dict.fromkeys(n for s in living for n in s.env):
        held = [(s, s.env[name]) for s in living if name in s.env]
        if any(value != held[0][1] for _, value in held):
            # A value chosen in one branch keeps what that branch proved, even if the others proved nothing.
            env[name] = join_all(_with_branch_facts(value, s) for s, value in held)
        else:
            env[name] = held[0][1]
    target.env = env
    target.facts = meet_maps([s.facts for s in living], configuration_only=not steered)


def _with_branch_facts(value: Value, state: State) -> Value:
    if not value.labels:
        return value
    return replace(value, facts=value.facts | meet([state.facts.get(x, frozenset()) for x in value.labels]))


def _truth(value: Value) -> bool | None:
    """Whether a condition is fixed in this context. Settings are not: an operator can change them."""
    if value.labels or value.const is UNSET or value.has("config"):
        return None
    return bool(value.const)


def _carries(value: Value, depth: int = 0) -> bool:
    """Does this value, or anything stored in it, come from the caller?"""
    if value.labels:
        return True
    if depth > 3:
        return False
    ref = value.ref
    inner: Iterable[Value] = value.items or ()
    if isinstance(ref, Instance):
        inner = [*inner, *ref.attrs.values()]
    elif isinstance(ref, Table):
        inner = [*inner, *(v for _, v in ref.entries)]
    elif isinstance(ref, Partial):
        inner = [*inner, *ref.args, *(v for _, v in ref.kwargs)]
    elif isinstance(ref, tuple):
        inner = [*inner, *ref[1].values()]
    elif isinstance(ref, Bound) and ref.env and depth < 2:
        inner = [*inner, *(v for v in ref.env.values() if v is not value)]
    return any(_carries(v, depth + 1) for v in inner)


def _lasting(facts: Facts) -> dict[str, frozenset[Fact]]:
    return {label: proved for label, proved in facts.items() if not label.endswith("[*]")}


def _condition(value: Value) -> Value:
    """Add what plain truthiness proves: on the false side of 'if name:' the value is empty."""
    if not value.labels or not value.whole or value.when_true or value.when_false:
        return value
    return replace(value, when_false={label: frozenset({guards.EMPTY}) for label in value.labels})


def _question(value: Value, yes: Fact | None = None, no: Fact | None = None) -> Value:
    return Value(
        when_true={label: frozenset({yes}) for label in value.labels} if yes else {},
        when_false={label: frozenset({no}) for label in value.labels} if no else {},
        props=frozenset({"asks"}),
    )


def _containment(value: Value) -> Fact:
    if value.has("resolved"):
        return guards.CONTAINED
    return guards.SYMLINK if value.has("normalized") else guards.NOT_RESOLVED


def _join_path(parts: list[Value]) -> Value:
    dirty = [p for p in parts if p.labels]
    if not dirty:
        ends = {"ends_sep"} if parts and parts[-1].is_text and parts[-1].const == "" else set()
        return Value(props=frozenset({"path"} | ends))
    merged = derived(dirty, "path")
    if any(p.lead or p.has("abs") for p in dirty):
        merged = merged.with_props("abs")
    if len(parts) == 1:
        return replace(dirty[0], props=dirty[0].props | merged.props, items=None, ref=None)
    return replace(merged, lead=parts[0].lead)


def _replaced(value: Value, old: Value, new: Value) -> Value:
    facts = set(value.facts)
    if old.is_text:
        if old.const in ("/", "\\") and not (new.is_text and "/" in new.const):
            facts.add(guards.NO_SEPARATOR if old.const == "/" else guards.DENYLIST)
        elif ".." in old.const:
            facts.add(guards.REPLACED)
    return replace(value, facts=frozenset(facts), whole=False, props=value.props - {"resolved", "normalized"})


def _piece(value: Value) -> Value:
    return value if value.const != "" else CLEAN


def _as_text(value: Value) -> Value:
    if value.const is not UNSET and not value.is_text and not value.labels:
        return Value(const=str(value.const))
    return replace(value, items=None, ref=None) if value.ref is not None or value.items is not None else value


def _list_of(items: list[Value]) -> Value:
    base = derived(items)
    return replace(base, items=tuple(items), lead=False, facts=frozenset())


def _listish(value: Value) -> Value:
    return value if value.items is not None or value.labels else Value(items=()).with_props("unknown_items")


def _element(value: Value) -> Value:
    """One element of something iterated over."""
    if value.items is not None:
        consts = tuple(i.const for i in value.items if i.const is not UNSET)
        merged = join_all(value.items)
        if value.items and len(consts) == len(value.items):
            return replace(merged, options=consts)
        return merged
    if value.is_text:
        return Value(options=tuple(value.const))
    return replace(
        value, props=value.props - {"splat", "argv", "enumerated", "root"}, lead=value.lead or value.whole
    )


def _callable(value: Value) -> bool:
    return isinstance(value.ref, Bound | Partial | tuple)


def _parameters(node: FunctionNode) -> list[ast.arg]:
    spec = node.args
    extra = [a for a in (spec.vararg, spec.kwarg) if a is not None]
    return [*spec.posonlyargs, *spec.args, *spec.kwonlyargs, *extra]


def _lowlevel_role(param: ast.arg, index: int, count: int) -> str:
    name = param.arg
    if name in ("name", "tool_name"):
        return "name"
    if name in ("params", "request", "req"):
        return "params"
    if name in ("ctx", "context", "_ctx", "_"):
        return "context"
    if name in ("arguments", "args", "tool_args", "kwargs"):
        return "arguments"
    return "name" if index == 0 and count > 1 else "arguments"


def _is_static(node: FunctionNode) -> bool:
    return _has_decorator(node, "staticmethod")


def _has_decorator(node: ast.AST, *names: str) -> bool:
    for decorator in getattr(node, "decorator_list", ()):
        target = decorator.func if isinstance(decorator, ast.Call) else decorator
        if isinstance(target, ast.Attribute):
            if target.attr in names:
                return True
        elif isinstance(target, ast.Name) and target.id in names:
            return True
    return False


def _has_validator(cls: Scope, name: str) -> bool:
    for function in cls.functions.values():
        for decorator in getattr(function.node, "decorator_list", ()):
            if isinstance(decorator, ast.Call) and "validator" in ast.unparse(decorator.func):
                fields = [a.value for a in decorator.args if isinstance(a, ast.Constant)]
                if name in fields or "*" in fields or "model_validator" in ast.unparse(decorator.func):
                    return True
    return False


def _find_function(scope: Scope, node: ast.AST) -> Scope | None:
    return next((s for s in scope.functions.values() if s.node is node), None)


def _has_break(body: list[ast.stmt]) -> bool:
    return any(isinstance(n, ast.Break) for statement in body for n in ast.walk(statement))


def _pattern_constants(pattern: ast.pattern) -> list[Any] | None:
    if isinstance(pattern, ast.MatchValue):
        return [pattern.value.value] if isinstance(pattern.value, ast.Constant) else [None]
    if isinstance(pattern, ast.MatchOr):
        found: list[Any] = []
        for option in pattern.patterns:
            inner = _pattern_constants(option)
            if inner is None:
                return None
            found += inner
        return found
    return None


def _is_wildcard(pattern: ast.pattern) -> bool:
    return isinstance(pattern, ast.MatchAs) and pattern.pattern is None
