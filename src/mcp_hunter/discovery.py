"""Find every tool, resource and prompt a server declares, and the text it sends to the model.

Supported styles: MCPServer (SDK 2.x), FastMCP (SDK 1.x and the separate fastmcp package), low-level
Server handlers, and explicit registration with add_tool.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterator
from dataclasses import dataclass, field

from mcp_hunter.loader import Project, Scope

KINDS = {
    "tool": "tool",
    "resource": "resource",
    "prompt": "prompt",
    "mcp_tool": "tool",
    "register_tool": "tool",
}
LOWLEVEL = {"call_tool": "tool", "get_prompt": "prompt"}
LOWLEVEL_KEYWORDS = {"on_call_tool": "tool", "on_get_prompt": "prompt"}
RELEVANT = re.compile(r"tool|resource|prompt|mcp|input_?schema", re.IGNORECASE)
"""A file without any of these words cannot declare anything."""
MCP_PACKAGES = frozenset({"mcp", "fastmcp"})
SAFE_TYPES = frozenset(
    (
        "int float bool None Literal UUID date datetime time timedelta Decimal Context ServerSession "
        "complex IPv4Address IPv6Address"
    ).split()
)


@dataclass(frozen=True, slots=True)
class Text:
    """A piece of text that reaches the model as part of a tool definition."""

    value: str
    file: str
    line: int
    where: str
    tool: str
    tool_line: int
    literal: bool = False
    """The text is one literal in the source, so its line breaks are source line breaks."""


@dataclass(slots=True)
class EntryPoint:
    scope: Scope
    name: str
    kind: str
    file: str
    line: int
    lowlevel: bool = False


@dataclass(slots=True)
class Discovery:
    entries: list[EntryPoint] = field(default_factory=list)
    texts: list[Text] = field(default_factory=list)


def all_scopes(scope: Scope) -> Iterator[Scope]:
    yield scope
    for inner in (*scope.functions.values(), *scope.classes.values()):
        yield from all_scopes(inner)


def own_nodes(scope: Scope) -> Iterator[ast.AST]:
    """Nodes of a scope, without the bodies of functions and classes defined in it."""
    queue: list[ast.AST] = list(scope.node.body)
    while queue:
        node = queue.pop()
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
            continue
        yield node
        queue.extend(ast.iter_child_nodes(node))


def uses_mcp(project: Project) -> bool:
    for module in project.modules:
        for scope in all_scopes(module.scope):
            if any(source.lstrip(".").split(".")[0] in MCP_PACKAGES for source, _ in scope.imports.values()):
                return True
    return False


def discover(project: Project) -> Discovery:
    result = Discovery()
    if not uses_mcp(project):
        return result
    seen: set[int] = set()

    def add(scope: Scope, name: str, kind: str, lowlevel: bool = False) -> None:
        if id(scope.node) not in seen:
            seen.add(id(scope.node))
            line = getattr(scope.node, "lineno", 1)
            result.entries.append(EntryPoint(scope, name, kind, scope.module.file, line, lowlevel))

    for module in project.modules:
        if not any(RELEVANT.search(line) for line in module.lines):
            continue
        for scope in all_scopes(module.scope):
            node = scope.node
            if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
                for decorator in node.decorator_list:
                    call = decorator if isinstance(decorator, ast.Call) else None
                    label = _decorator_label(call.func if call else decorator, scope)
                    if label in KINDS:
                        name = _tool_name(call, scope) if KINDS[label] == "tool" else None
                        add(scope, name or node.name, KINDS[label])
                        result.texts += _function_texts(scope, call, name or node.name, project)
                    elif label in LOWLEVEL and isinstance(decorator, ast.Call):
                        add(scope, node.name, LOWLEVEL[label], lowlevel=True)
                    elif label == "read_resource" and call:
                        add(scope, node.name, "resource")
            for item in own_nodes(scope):
                if isinstance(item, ast.Call):
                    _registration(item, scope, project, add, result)
                    result.texts += _tool_object_texts(item, scope)
                elif isinstance(item, ast.Dict):
                    result.texts += _tool_dict_texts(item, scope)
    result.entries.sort(key=lambda e: (e.file, e.line))
    unique = {(t.value, t.file, t.line, t.where): t for t in result.texts if t.value.strip()}
    result.texts = sorted(unique.values(), key=lambda t: (t.file, t.line))
    return result


def _decorator_label(node: ast.expr, scope: Scope) -> str:
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Name):
        if node.id in ("mcp_tool", "register_tool"):
            return node.id
        source = scope.module.scope.imports.get(node.id, ("", None))[0]
        return node.id if source.split(".")[0] in MCP_PACKAGES else ""
    return ""


def _tool_name(call: ast.Call | None, scope: Scope) -> str | None:
    if call is None:
        return None
    for keyword in call.keywords:
        if keyword.arg == "name":
            return fold(keyword.value, scope)
    return fold(call.args[0], scope) if call.args else None


def _registration(node: ast.Call, scope: Scope, project: Project, add: object, result: Discovery) -> None:
    assert callable(add)
    func = node.func
    target: ast.expr | None = None
    options: ast.Call = node
    if isinstance(func, ast.Attribute) and func.attr in ("add_tool", "from_function", "register_tool"):
        target = next((a for a in node.args if not isinstance(a, ast.Constant)), None)
        if target is None:
            target = next((k.value for k in node.keywords if k.arg in ("fn", "func", "handler")), None)
        if isinstance(target, ast.Call):
            return
    elif isinstance(func, ast.Call) and isinstance(func.func, ast.Attribute) and func.func.attr in KINDS:
        target, options = (node.args[0] if node.args else None), func
    elif isinstance(func, ast.Attribute) and func.attr in KINDS and node.args:
        target = node.args[0]  # server.tool(function, name="...")
    for keyword in node.keywords:
        if keyword.arg in LOWLEVEL_KEYWORDS:
            for found in _functions_of(keyword.value, scope, project):
                add(found, found.name, LOWLEVEL_KEYWORDS[keyword.arg], lowlevel=True)
    if target is None:
        return
    for found in _functions_of(target, scope, project):
        name = _tool_name(ast.Call(func, [], options.keywords), scope) or found.name
        add(found, name, "tool")
        result.texts += _function_texts(found, options, name, project)


def _functions_of(node: ast.expr, scope: Scope, project: Project) -> list[Scope]:
    """The project functions an expression refers to, if that is easy to tell."""
    if isinstance(node, ast.Name):
        current: Scope | None = scope
        while current is not None:
            if node.id in current.functions:
                return [current.functions[node.id]]
            if node.id in current.imports:
                source, attribute = current.imports[node.id]
                module = project.find_module(source, scope.module)
                if module is not None and attribute in module.scope.functions:
                    return [module.scope.functions[attribute]]
            current = current.parent
        for item in own_nodes(scope):
            if isinstance(item, ast.For) and isinstance(item.target, ast.Name) and item.target.id == node.id:
                if isinstance(item.iter, ast.List | ast.Tuple):
                    return [f for e in item.iter.elts for f in _functions_of(e, scope, project)]
    if isinstance(node, ast.Attribute):
        if isinstance(node.value, ast.Name):
            if node.value.id == "self":
                current = scope
                while current is not None:
                    if isinstance(current.node, ast.ClassDef) and node.attr in current.functions:
                        return [current.functions[node.attr]]
                    current = current.parent
            imported = scope.module.scope.imports.get(node.value.id)
            if imported is not None:
                dotted = imported[0] + (f".{imported[1]}" if imported[1] else "")
                module = project.find_module(dotted, scope.module)
                if module is not None and node.attr in module.scope.functions:
                    return [module.scope.functions[node.attr]]
        methods = [
            s
            for m in project.modules
            for s in all_scopes(m.scope)
            if s.name == node.attr and s.parent is not None and isinstance(s.parent.node, ast.ClassDef)
        ]
        if len(methods) == 1:
            return methods
    return []


# --- text ------------------------------------------------------------------------------------------------


def fold(node: ast.expr | None, scope: Scope, depth: int = 0) -> str | None:
    """The text of an expression, if it is fixed in the source. Unknown pieces of an f-string are dropped."""
    if node is None or depth > 8:
        return None
    if isinstance(node, ast.Constant):
        return node.value if isinstance(node.value, str) else None
    if isinstance(node, ast.JoinedStr):
        return "".join(fold(v, scope, depth + 1) or "" for v in node.values)
    if isinstance(node, ast.FormattedValue):
        return fold(node.value, scope, depth + 1)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = fold(node.left, scope, depth + 1), fold(node.right, scope, depth + 1)
        return None if left is None and right is None else (left or "") + (right or "")
    if isinstance(node, ast.Name):
        current: Scope | None = scope
        while current is not None:
            if node.id in current.assigns:
                return fold(current.assigns[node.id], current, depth + 1)
            current = current.parent
    if isinstance(node, ast.Call):
        if isinstance(node.func, ast.Attribute) and node.func.attr in (
            "strip",
            "format",
            "dedent",
            "cleandoc",
        ):
            inner = (
                node.args[0] if node.func.attr in ("dedent", "cleandoc") and node.args else node.func.value
            )
            return fold(inner, scope, depth + 1)
        if isinstance(node.func, ast.Name) and node.func.id in ("dedent", "cleandoc") and node.args:
            return fold(node.args[0], scope, depth + 1)
    return None


def _function_texts(scope: Scope, call: ast.Call | None, tool: str, project: Project) -> list[Text]:
    node = scope.node
    assert isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef)
    file, start = scope.module.file, node.lineno
    found = [Text(tool, file, call.lineno if call else start, "name", tool, start)]
    described = False
    for keyword in call.keywords if call else ():
        if keyword.arg in ("description", "title", "annotations", "instructions"):
            where = {"annotations": "annotation"}.get(keyword.arg, keyword.arg)
            found += _strings(keyword.value, scope, where, tool, start)
            described = described or keyword.arg == "description"
    docstring = ast.get_docstring(node, clean=False)
    if docstring and not described:
        found.append(Text(docstring, file, node.body[0].lineno, "description", tool, start, literal=True))
    params = [*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs]
    for param in params:
        where = f"parameter '{param.arg}'"
        if param.annotation is not None:
            found += _field_texts(param.annotation, scope, where, tool, start)
            for model in _model_classes(param.annotation, scope, project):
                found += _model_texts(model, tool, start)
    for default in [*node.args.defaults, *(d for d in node.args.kw_defaults if d is not None)]:
        found += _field_texts(default, scope, "parameter default", tool, start)
    return found


def _strings(node: ast.expr, scope: Scope, where: str, tool: str, start: int) -> list[Text]:
    whole = fold(node, scope)
    if whole is not None:
        literal = isinstance(node, ast.Constant) and (node.end_lineno or 0) - node.lineno == whole.count("\n")
        return [Text(whole, scope.module.file, node.lineno, where, tool, start, literal)]
    return [
        Text(n.value, scope.module.file, n.lineno, where, tool, start)
        for n in ast.walk(node)
        if isinstance(n, ast.Constant) and isinstance(n.value, str)
    ]


def _field_texts(node: ast.expr, scope: Scope, where: str, tool: str, start: int) -> list[Text]:
    found: list[Text] = []
    for item in ast.walk(node):
        if isinstance(item, ast.Call) and _last_name(item.func) in ("Field", "Param", "Body", "Doc"):
            for keyword in item.keywords:
                if keyword.arg in ("description", "title", "examples", "json_schema_extra"):
                    found += _strings(keyword.value, scope, where, tool, start)
            if _last_name(item.func) == "Doc" and item.args:
                found += _strings(item.args[0], scope, where, tool, start)
    if isinstance(node, ast.Subscript) and _last_name(node.value) == "Annotated":
        extra = node.slice.elts[1:] if isinstance(node.slice, ast.Tuple) else []
        for item in extra:
            if fold(item, scope) is not None:
                found += _strings(item, scope, where, tool, start)
    return found


def _model_classes(annotation: ast.expr, scope: Scope, project: Project) -> list[Scope]:
    found = []
    for item in ast.walk(annotation):
        if not isinstance(item, ast.Name):
            continue
        cls = scope.module.scope.classes.get(item.id)
        if cls is None and item.id in scope.module.scope.imports:
            source, attribute = scope.module.scope.imports[item.id]
            module = project.find_module(source, scope.module)
            cls = module.scope.classes.get(attribute or "") if module else None
        if cls is not None and isinstance(cls.node, ast.ClassDef):
            found.append(cls)
    return found


def _model_texts(cls: Scope, tool: str, start: int) -> list[Text]:
    found: list[Text] = []
    docstring = ast.get_docstring(cls.node, clean=False)
    if docstring:
        found.append(Text(docstring, cls.module.file, cls.node.body[0].lineno, "input model", tool, start))
    for name in dict.fromkeys([*cls.annotations, *cls.assigns]):
        for expression in (cls.annotations.get(name), cls.assigns.get(name)):
            if expression is not None:
                found += _field_texts(expression, cls, f"parameter '{name}'", tool, start)
    return found


def _tool_object_texts(node: ast.Call, scope: Scope) -> list[Text]:
    if _last_name(node.func) not in (
        "Tool",
        "FunctionTool",
        "Prompt",
        "Resource",
        "MCPServer",
        "FastMCP",
        "Server",
    ):
        return []
    keywords = {k.arg: k.value for k in node.keywords if k.arg}
    if _last_name(node.func) in ("MCPServer", "FastMCP", "Server"):
        value = keywords.get("instructions")
        return _strings(value, scope, "server instructions", "(server)", node.lineno) if value else []
    return _definition_texts(keywords, scope, node.lineno) if "name" in keywords else []


def _tool_dict_texts(node: ast.Dict, scope: Scope) -> list[Text]:
    keys = {
        k.value: v
        for k, v in zip(node.keys, node.values, strict=True)
        if isinstance(k, ast.Constant) and isinstance(k.value, str)
    }
    if "name" in keys and "description" in keys and keys.keys() & {"inputSchema", "input_schema"}:
        return _definition_texts(keys, scope, node.lineno)
    return []


def _definition_texts(parts: dict[str, ast.expr], scope: Scope, line: int) -> list[Text]:
    tool = fold(parts.get("name"), scope) or "(unknown)"
    found = [Text(tool, scope.module.file, line, "name", tool, line)]
    for key in ("description", "title", "annotations"):
        if key in parts:
            found += _strings(parts[key], scope, key, tool, line)
    schema = parts.get("inputSchema") or parts.get("input_schema")
    if schema is not None:
        found += _schema_texts(schema, scope, tool, line, "input schema")
    return found


def _schema_texts(node: ast.expr, scope: Scope, tool: str, line: int, where: str) -> list[Text]:
    if isinstance(node, ast.Dict):
        found: list[Text] = []
        for key, value in zip(node.keys, node.values, strict=True):
            name = fold(key, scope)
            if name is not None and key is not None:
                found.append(Text(name, scope.module.file, key.lineno, where, tool, line))
            label = (
                f"parameter '{name}'"
                if where == "properties"
                else ("properties" if name == "properties" else where)
            )
            found += _schema_texts(value, scope, tool, line, label)
        return found
    if isinstance(node, ast.List | ast.Tuple):
        return [t for e in node.elts for t in _schema_texts(e, scope, tool, line, where)]
    text = fold(node, scope)
    return [Text(text, scope.module.file, node.lineno, where, tool, line)] if text is not None else []


# --- annotations -----------------------------------------------------------------------------------------


def _last_name(node: ast.AST | None) -> str:
    if isinstance(node, ast.Attribute):
        return node.attr
    return node.id if isinstance(node, ast.Name) else ""


def unwrap_annotation(node: ast.expr | None) -> ast.expr | None:
    """Remove Annotated, Optional, quotes and '| None' around a type."""
    for _ in range(6):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            try:
                node = ast.parse(node.value, mode="eval").body
            except (SyntaxError, ValueError, RecursionError):
                return None
        elif isinstance(node, ast.Subscript) and _last_name(node.value) in ("Annotated", "Optional", "Union"):
            members = node.slice.elts if isinstance(node.slice, ast.Tuple) else [node.slice]
            if _last_name(node.value) == "Union":
                members = [m for m in members if not _is_none(m)]
                if len(members) != 1:
                    return node
            node = members[0]
        elif isinstance(node, ast.BinOp) and _is_none(node.right):
            node = node.left
        elif isinstance(node, ast.BinOp) and _is_none(node.left):
            node = node.right
        else:
            return node
    return node


def _is_none(node: ast.expr) -> bool:
    return isinstance(node, ast.Constant) and node.value is None


def clean_annotation(node: ast.expr | None, scope: Scope, project: Project) -> bool:
    """True when the SDK rejects any value that could be dangerous text, such as int or an Enum."""
    inner = unwrap_annotation(node)
    if inner is None:
        return False
    if _is_none(inner):
        return True
    if isinstance(inner, ast.BinOp):
        return clean_annotation(inner.left, scope, project) and clean_annotation(inner.right, scope, project)
    if isinstance(inner, ast.Subscript):
        outer = _last_name(inner.value)
        if outer == "Literal" or outer in SAFE_TYPES:
            return True
        members = inner.slice.elts if isinstance(inner.slice, ast.Tuple) else [inner.slice]
        return outer in ("list", "List", "set", "tuple", "Sequence", "Union", "dict", "Dict") and all(
            clean_annotation(m, scope, project) for m in members
        )
    name = _last_name(inner)
    if name in SAFE_TYPES:
        return True
    if isinstance(inner, ast.Name):
        for cls in _model_classes(inner, scope, project):
            bases = {_last_name(b) for b in cls.node.bases}  # type: ignore[union-attr]
            return bool(bases & {"Enum", "StrEnum", "IntEnum"})
        alias = scope.module.scope.assigns.get(name)
        if isinstance(alias, ast.Subscript) and _last_name(alias.value) == "Literal":
            return True
    return False


def field_pattern(node: ast.expr | None) -> str | None:
    """The regular expression that pydantic enforces on a parameter, if any."""
    if node is None:
        return None
    for item in ast.walk(node):
        if isinstance(item, ast.Call) and _last_name(item.func) in ("Field", "StringConstraints", "constr"):
            for keyword in item.keywords:
                if keyword.arg in ("pattern", "regex") and isinstance(keyword.value, ast.Constant):
                    if isinstance(keyword.value.value, str):
                        return keyword.value.value
    return None
