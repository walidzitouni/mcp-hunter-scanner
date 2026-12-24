"""Read a project from disk without ever importing or running it."""

from __future__ import annotations

import ast
import os
import warnings
from dataclasses import dataclass, field
from pathlib import Path

MAX_FILE_BYTES = 2_000_000
MAX_FILES = 20_000
SKIPPED_FOLDERS = frozenset(
    (
        ".git .hg .svn .venv venv env node_modules __pycache__ site-packages .tox .nox .mypy_cache "
        ".ruff_cache .pytest_cache build dist .eggs"
    ).split()
)
TEST_FOLDERS = frozenset({"tests", "test", "testing"})

type FunctionNode = ast.FunctionDef | ast.AsyncFunctionDef


@dataclass(eq=False, slots=True)
class Scope:
    """A module, class or function body, and the names defined in it."""

    module: Module
    node: ast.Module | ast.ClassDef | FunctionNode
    parent: Scope | None
    functions: dict[str, Scope] = field(default_factory=dict)
    classes: dict[str, Scope] = field(default_factory=dict)
    imports: dict[str, tuple[str, str | None]] = field(default_factory=dict)
    """local name -> (module path, attribute or None). Relative imports keep their leading dots."""
    assigns: dict[str, ast.expr] = field(default_factory=dict)
    annotations: dict[str, ast.expr] = field(default_factory=dict)

    @property
    def name(self) -> str:
        return getattr(self.node, "name", "<module>")


@dataclass(eq=False, slots=True)
class Module:
    file: str
    parts: tuple[str, ...]
    is_package: bool
    tree: ast.Module
    lines: list[str]
    scope: Scope = field(init=False)

    def source(self, line: int) -> str:
        return self.lines[line - 1].strip() if 0 < line <= len(self.lines) else ""


@dataclass(slots=True)
class Project:
    root: Path
    modules: list[Module]
    notes: list[str]
    _by_last: dict[str, list[Module]] = field(default_factory=dict)

    def index(self) -> None:
        for module in self.modules:
            if module.parts:
                self._by_last.setdefault(module.parts[-1], []).append(module)

    def find_module(self, dotted: str, importer: Module) -> Module | None:
        """Resolve an import to a project file, preferring the one nearest to the importer."""
        level = len(dotted) - len(dotted.lstrip("."))
        wanted = tuple(part for part in dotted.lstrip(".").split(".") if part)
        if level:
            package = importer.parts if importer.is_package else importer.parts[:-1]
            if level > 1:
                package = package[: -(level - 1)]
            target = package + wanted
            if not target:
                return next((m for m in self.modules if not m.parts), None)
            return next((m for m in self._by_last.get(target[-1], ()) if m.parts == target), None)
        if not wanted:
            return None
        matches = [m for m in self._by_last.get(wanted[-1], ()) if m.parts[-len(wanted) :] == wanted]
        if not matches:
            return None
        return max(matches, key=lambda m: (_shared(m.parts, importer.parts), -len(m.parts)))


def _shared(a: tuple[str, ...], b: tuple[str, ...]) -> int:
    count = 0
    for left, right in zip(a, b, strict=False):
        if left != right:
            break
        count += 1
    return count


def _build_scope(
    module: Module, node: ast.Module | ast.ClassDef | FunctionNode, parent: Scope | None
) -> Scope:
    scope = Scope(module, node, parent)
    pending: list[ast.AST] = list(reversed(node.body))
    while pending:
        item = pending.pop()
        if isinstance(item, ast.FunctionDef | ast.AsyncFunctionDef):
            scope.functions[item.name] = _build_scope(module, item, scope)
        elif isinstance(item, ast.ClassDef):
            scope.classes[item.name] = _build_scope(module, item, scope)
        elif isinstance(item, ast.Import):
            for alias in item.names:
                if alias.asname:
                    scope.imports[alias.asname] = (alias.name, None)
                else:
                    top = alias.name.split(".")[0]
                    scope.imports[top] = (top, None)
        elif isinstance(item, ast.ImportFrom):
            source = "." * item.level + (item.module or "")
            for alias in item.names:
                scope.imports[alias.asname or alias.name] = (source, alias.name)
        else:
            if isinstance(item, ast.Assign):
                for target in item.targets:
                    if isinstance(target, ast.Name):
                        scope.assigns[target.id] = item.value
            elif isinstance(item, ast.AnnAssign) and isinstance(item.target, ast.Name):
                scope.annotations[item.target.id] = item.annotation
                if item.value is not None:
                    scope.assigns[item.target.id] = item.value
            elif isinstance(item, ast.expr):
                continue
            pending.extend(
                child
                for child in reversed(list(ast.iter_child_nodes(item)))
                if isinstance(child, ast.stmt | ast.ExceptHandler | ast.match_case)
            )
    return scope


def parse_source(text: str, file: str, parts: tuple[str, ...], is_package: bool = False) -> Module:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        tree = ast.parse(text)
    module = Module(file, parts, is_package, tree, text.splitlines())
    module.scope = _build_scope(module, tree, None)
    return module


def load_project(root: Path, include_tests: bool = False) -> Project:
    root = root.resolve()
    notes: list[str] = []
    modules: list[Module] = []
    if root.is_file():
        files = [root]
        root = root.parent
    else:
        files = []
        other = 0
        for folder, names, filenames in os.walk(root, followlinks=False):
            names[:] = sorted(
                n
                for n in names
                if n not in SKIPPED_FOLDERS
                and (include_tests or n not in TEST_FOLDERS)
                and not (Path(folder) / n / "pyvenv.cfg").exists()
            )
            files += [Path(folder) / n for n in sorted(filenames) if n.endswith(".py")]
            other += sum(n.endswith((".ts", ".js", ".mjs", ".tsx")) for n in filenames)
        if other:
            notes.append(
                f"{other} TypeScript or JavaScript files were not analysed. Only Python is supported."
            )
    if len(files) > MAX_FILES:
        notes.append(f"Only the first {MAX_FILES} of {len(files)} Python files were read.")
        files = files[:MAX_FILES]
    for path in files:
        relative = path.relative_to(root)
        name = relative.as_posix()
        if not include_tests and (path.name.startswith("test_") or path.name == "conftest.py"):
            continue
        if path.is_symlink() or not path.resolve().is_relative_to(root):
            notes.append(f"{name}: skipped, symbolic link.")
            continue
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                notes.append(f"{name}: skipped, larger than {MAX_FILE_BYTES} bytes.")
                continue
            text = path.read_bytes().decode("utf-8-sig")
            is_package = path.name == "__init__.py"
            parts = relative.parent.parts if is_package else relative.with_suffix("").parts
            modules.append(parse_source(text, name, parts, is_package))
        except (SyntaxError, ValueError, RecursionError, MemoryError, OSError) as error:
            notes.append(f"{name}: not analysed ({type(error).__name__}).")
    project = Project(root, modules, notes)
    project.index()
    return project
