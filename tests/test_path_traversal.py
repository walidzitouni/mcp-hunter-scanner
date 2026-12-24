"""Path traversal: which checks are accepted, and what is said about the others."""

import pytest
from helpers import ids, scan_code

from mcp_hunter.models import Confidence, Severity

PATH = "MCPH-PATH-001"
SETUP = """
import os, shutil, re
from pathlib import Path
BASE = Path("/srv/data").resolve()
ROOT = "/srv/data"
"""


def tool(statement: str, setup: str = "", params: str = "x: str") -> str:
    lines = "\n".join("    " + line for line in statement.splitlines())
    return f"{SETUP}\n{setup}\n@mcp.tool()\ndef t({params}):\n{lines}\n"


@pytest.mark.parametrize(
    "statement",
    [
        "open(x)",
        "open(f'/srv/data/{x}.txt')",
        "Path(x).read_text()",
        "(BASE / x).unlink()",
        "BASE.joinpath(x).write_text('')",
        "shutil.copy('/etc/hosts', os.path.join(ROOT, x))",
        "p = Path(ROOT) / x\nwith p.open() as f:\n    pass",
        "p = os.path.abspath(x)\nos.remove(p)",
        "p = Path(x).expanduser().resolve()\np.read_text()",
        "for p in (BASE / x).iterdir():\n    pass",
    ],
)
def test_unchecked_path_is_found(statement: str) -> None:
    assert ids(scan_code(tool(statement))) == [PATH]


@pytest.mark.parametrize(
    "statement",
    [
        "open('/srv/data/fixed')",
        "p = (BASE / x).resolve()\np.relative_to(BASE)\nreturn p.read_text()",
        "p = (BASE / x).resolve()\ntry:\n    p.relative_to(BASE)\nexcept ValueError:\n    raise\nreturn p.read_text()",
        "p = (BASE / x).resolve()\nif BASE != p and BASE not in p.parents:\n    raise ValueError\nreturn p.read_text()",
        "p = os.path.realpath(x)\nif p != ROOT and not p.startswith(ROOT + os.sep):\n    raise ValueError\nopen(p)",
        "p = os.path.realpath(x)\nif os.path.relpath(p, ROOT).startswith('..'):\n    raise ValueError\nopen(p)",
        "if '..' in x or x.startswith('/'):\n    raise ValueError\nopen(os.path.join(ROOT, x))",
        "if '..' in x or os.path.isabs(x):\n    raise ValueError\nopen(os.path.join(ROOT, x))",
        "if '/' in x or '\\\\' in x:\n    raise ValueError\nopen(os.path.join(ROOT, x))",
        "open(os.path.join(ROOT, os.path.basename(x)))",
        "name = re.sub(r'[^a-zA-Z0-9_]', '_', x)\nopen(f'/srv/data/{name}')",
        "p = ROOT\nif x:\n    p = str((BASE / x).resolve())\n    if not Path(p).is_relative_to(BASE):\n        raise ValueError\nopen(p)",
    ],
)
def test_sound_checks_are_accepted(statement: str) -> None:
    assert [(f.guard, f.guard_detail) for f in scan_code(tool(statement))] == []


@pytest.mark.parametrize(
    ("statement", "reason"),
    [
        ("p = os.path.realpath(x)\nif not p.startswith(ROOT):\n    raise ValueError\nopen(p)", "sibling"),
        (
            "p = (BASE / x).resolve()\nif not str(p).startswith(str(BASE)):\n    raise ValueError\nopen(p)",
            "sibling",
        ),
        (
            "p = os.path.join(ROOT, x)\nif not p.startswith(ROOT + '/'):\n    raise ValueError\nopen(p)",
            "resolved",
        ),
        ("if '..' in x:\n    raise ValueError\nopen(os.path.join(ROOT, x))", "absolute"),
        ("if x.startswith('/'):\n    raise ValueError\nopen(os.path.join(ROOT, x))", "'../'"),
        ("open(ROOT + '/' + x.replace('..', ''))", "replace()"),
    ],
)
def test_flawed_checks_are_explained(statement: str, reason: str) -> None:
    (finding,) = scan_code(tool(statement))
    assert finding.guard == "flawed" and reason in finding.guard_detail


def test_symlink_only_weakness_is_low_confidence() -> None:
    code = tool("p = os.path.abspath(x)\nif not p.startswith(ROOT + '/'):\n    raise ValueError\nopen(p)")
    assert scan_code(code) == []
    (finding,) = scan_code(code, Confidence.LOW)
    assert "symlink" in finding.guard_detail


def test_check_that_depends_on_configuration_is_low_confidence() -> None:
    setup = """
ALLOWED = os.environ.get("ALLOWED")
def validate(p):
    if ALLOWED is None:
        return
    if not Path(p).resolve().is_relative_to(Path(ALLOWED).resolve()):
        raise ValueError
"""
    code = tool("validate(x)\nopen(x)", setup)
    assert scan_code(code) == []
    (finding,) = scan_code(code, Confidence.LOW)
    assert finding.guard == "conditional"


def test_checking_one_file_does_not_cover_the_list() -> None:
    code = tool("if '/' in xs[0]:\n    raise ValueError\nopen(y)", params="xs: list[str], y: str")
    assert ids(scan_code(code)) == [PATH]


def test_write_is_more_severe_than_read() -> None:
    (read,) = scan_code(tool("open(x)"))
    (write,) = scan_code(tool("open('/srv/data/' + x, 'w')"))
    assert (read.severity, write.severity) == (Severity.MEDIUM, Severity.HIGH)


def test_content_is_not_a_path() -> None:
    assert scan_code(tool("with open('/srv/data/f', 'w') as f:\n    f.write(x)")) == []


def test_content_read_from_a_file_is_not_the_parameter() -> None:
    code = tool("data = open('/srv/data/' + x).read()\nopen(data)")
    assert [f.line for f in scan_code(code)] == [scan_code(tool("open('/srv/data/' + x)"))[0].line]


def test_several_allowed_folders() -> None:
    setup = """
def inside(path, roots):
    real = os.path.realpath(path)
    for root in roots:
        if not root:
            continue
        base = os.path.realpath(str(root))
        try:
            if os.path.commonpath([real, base]) == base:
                return True
        except ValueError:
            continue
    return False
"""
    code = "if os.path.isabs(x):\n    p = os.path.realpath(x)\n    if not inside(p, [BASE, ROOT]):\n        return 1\n"
    assert scan_code(tool(code + "    open(p)", setup)) == []


@pytest.mark.parametrize("params", ["x: str, y: bool", "x: str, y: int = 0", "x: str, y: str"])
def test_caller_can_choose_the_unchecked_branch(params: str) -> None:
    code = (
        "if y:\n    p = os.path.realpath(x)\n    if not p.startswith('/srv/data/'):\n        raise ValueError\n"
        "else:\n    p = x\nopen(p)"
    )
    (finding,) = scan_code(tool(code, params=params))
    assert (finding.guard, finding.confidence) == ("none", Confidence.HIGH)


def test_branch_that_is_checked_keeps_its_check() -> None:
    code = (
        "p = None\nif x.startswith('/'):\n    p = os.path.realpath(x)\n    if not p.startswith('/srv/data/'):\n"
        "        raise ValueError\nelse:\n    p = 'default.txt'\nopen(p)"
    )
    assert scan_code(tool(code)) == []


@pytest.mark.parametrize("use", ["open(r.filename)", "open(getattr(r, 'path'))", "open(r.get_path())"])
def test_value_from_unknown_object_is_low_confidence(use: str) -> None:
    code = "from lib import parse\n" + tool("r = parse(x)\n" + use)
    assert scan_code(code) == []
    assert [f.confidence for f in scan_code(code, Confidence.LOW)] == [Confidence.LOW]


def test_certain_value_wins_over_uncertain_one() -> None:
    code = "from lib import parse\n" + tool("p = x if x.startswith('/') else parse(x).name\nopen(p)")
    (finding,) = scan_code(code)
    assert finding.confidence == Confidence.HIGH
