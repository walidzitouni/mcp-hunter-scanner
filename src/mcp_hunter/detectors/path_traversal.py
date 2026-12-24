"""Path traversal (CWE-22): a parameter decides which file is read, written or deleted."""

from __future__ import annotations

from collections.abc import Iterator

from mcp_hunter import rules
from mcp_hunter.detectors.common import build
from mcp_hunter.models import Confidence, Finding, Severity
from mcp_hunter.taint import Call
from mcp_hunter.values import PATH, Value

READ, WRITE = "read", "write"
FUNCTIONS: dict[str, tuple[str, tuple[int, ...]]] = {
    "builtins.open": (READ, (0,)),
    "io.open": (READ, (0,)),
    "codecs.open": (READ, (0,)),
    "aiofiles.open": (READ, (0,)),
    "anyio.open_file": (READ, (0,)),
    "os.open": (READ, (0,)),
    "os.listdir": (READ, (0,)),
    "os.scandir": (READ, (0,)),
    "os.walk": (READ, (0,)),
    "glob.glob": (READ, (0,)),
    "glob.iglob": (READ, (0,)),
    "zipfile.ZipFile": (READ, (0,)),
    "tarfile.open": (READ, (0,)),
    "sqlite3.connect": (WRITE, (0,)),
    "os.remove": (WRITE, (0,)),
    "os.unlink": (WRITE, (0,)),
    "os.rmdir": (WRITE, (0,)),
    "os.removedirs": (WRITE, (0,)),
    "os.mkdir": (WRITE, (0,)),
    "os.makedirs": (WRITE, (0,)),
    "os.chmod": (WRITE, (0,)),
    "os.truncate": (WRITE, (0,)),
    "os.rename": (WRITE, (0, 1)),
    "os.replace": (WRITE, (0, 1)),
    "os.symlink": (WRITE, (0, 1)),
    "os.link": (WRITE, (0, 1)),
    "shutil.rmtree": (WRITE, (0,)),
    "shutil.copy": (WRITE, (0, 1)),
    "shutil.copy2": (WRITE, (0, 1)),
    "shutil.copyfile": (WRITE, (0, 1)),
    "shutil.copytree": (WRITE, (0, 1)),
    "shutil.move": (WRITE, (0, 1)),
    "shutil.unpack_archive": (WRITE, (0, 1)),
    "git.Repo": (READ, (0,)),
    "git.Repo.init": (WRITE, (0,)),
    "git.Repo.clone_from": (WRITE, (1,)),
    "openpyxl.load_workbook": (READ, (0,)),
    "pandas.read_csv": (READ, (0,)),
    "pandas.read_excel": (READ, (0,)),
    "pandas.read_json": (READ, (0,)),
    "pandas.read_parquet": (READ, (0,)),
    "PIL.Image.open": (READ, (0,)),
    "docx.Document": (READ, (0,)),
    "pptx.Presentation": (READ, (0,)),
    "fitz.open": (READ, (0,)),
    "numpy.load": (READ, (0,)),
}
KEYWORDS = ("file", "path", "filename", "src", "dst", "name", "to_path", "database", "filepath")
PATH_METHODS = {
    "open": READ, "read_text": READ, "read_bytes": READ, "iterdir": READ, "glob": READ, "rglob": READ, "walk": READ,
    "write_text": WRITE, "write_bytes": WRITE, "unlink": WRITE, "rmdir": WRITE, "mkdir": WRITE, "touch": WRITE,
    "rename": WRITE, "replace": WRITE, "chmod": WRITE, "symlink_to": WRITE, "hardlink_to": WRITE,
}  # fmt: skip
SAVERS = ("openpyxl.Workbook().save", "openpyxl.load_workbook().save", "PIL.Image.open().save")


def inspect(call: Call) -> Iterator[Finding]:
    name = call.name
    if name in FUNCTIONS:
        access, positions = FUNCTIONS[name]
        if name.endswith("open") and _opens_for_writing(call, 1):
            access = WRITE
        candidates = [call.args[i] for i in positions if i < len(call.args)]
        if not candidates:
            candidates = [call.kwargs[k] for k in KEYWORDS if k in call.kwargs]
        yield from _report(call, candidates, access)
    elif name.startswith(".") and call.receiver is not None and call.receiver.has("path"):
        method = name[1:]
        access_kind = PATH_METHODS.get(method)
        if access_kind is None or (method == "replace" and len(call.args) != 1):
            return
        access = WRITE if method == "open" and _opens_for_writing(call, 0) else access_kind
        targets = [call.receiver]
        if method in ("rename", "replace", "symlink_to", "hardlink_to"):
            targets += call.args[:1]
        yield from _report(call, targets, access)
    elif name in SAVERS or (name.startswith("openpyxl.") and name.endswith(".save")):
        yield from _report(call, list(call.args[:1]), WRITE)
    elif name.startswith("git.Repo().index.") and name.rsplit(".", 1)[1] in ("add", "remove", "move"):
        yield from _report(call, [_flatten(a) for a in call.args[:1]], READ)


def _report(call: Call, values: list[Value], access: str) -> Iterator[Finding]:
    for value in values:
        if not value.labels:
            continue
        severity = Severity.HIGH if access == WRITE else Severity.MEDIUM
        if value.trace and not value.whole:
            severity = Severity.HIGH
        action = (
            "decides which path is written or changed" if access == WRITE else "decides which path is read"
        )
        finding = build(call, rules.PATH, value, PATH, action, severity, Confidence.HIGH)
        if finding is not None:
            yield finding
            return


def _opens_for_writing(call: Call, index: int) -> bool:
    mode = call.arg(index, "mode")
    return mode is not None and mode.is_text and any(c in mode.const for c in "wax+")


def _flatten(value: Value) -> Value:
    if value.items:
        return next((i for i in value.items if i.labels), value)
    return value
