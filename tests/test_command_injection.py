"""Command injection rules and the engine features they depend on."""

import pytest
from helpers import ids, scan_code

from mcp_hunter.models import Confidence, Severity

SHELL, OPTION, CODE = "MCPH-CMD-001", "MCPH-CMD-002", "MCPH-CMD-003"


def body(statement: str, setup: str = "", params: str = "x: str") -> str:
    lines = "\n".join("    " + line for line in statement.splitlines())
    return f"import subprocess, os, shlex, asyncio, re\n{setup}\n@mcp.tool()\ndef t({params}):\n{lines}\n"


@pytest.mark.parametrize(
    "statement",
    [
        "os.system('ls ' + x)",
        "os.popen(f'ls {x}')",
        "subprocess.run('ls %s' % x, shell=True)",
        "subprocess.run('ls {}'.format(x), shell=True)",
        "subprocess.run(' '.join(['ls', x]), shell=True)",
        "subprocess.Popen(args='ls ' + x, shell=True)",
        "subprocess.run(['sh', '-c', 'ls ' + x])",
        "c = 'ls '\nc += x\nos.system(c)",
        "for part in x.split():\n    os.system('ls ' + part)",
        "with open('/dev/null') as f:\n    os.system('ls ' + x)",
        "try:\n    os.system('ls ' + x)\nexcept OSError:\n    pass",
        "(lambda c: os.system(c))('ls ' + x)",
        "d = {'cmd': 'ls ' + x}\nos.system(d['cmd'])",
        "os.system('ls ' + (x or '.'))",
        "os.system('ls ' + ' '.join(p for p in x.split()))",
    ],
)
def test_shell_is_found(statement: str) -> None:
    assert ids(scan_code(body(statement))) == [SHELL]


@pytest.mark.parametrize(
    "statement",
    [
        "os.system('ls')",
        "os.system('ls ' + str(len(x)))",
        "os.system('ls ' + str(int(x)))",
        "if x in ('a', 'b'):\n    os.system('ls ' + x)",
        "if x != 'a':\n    return\nos.system('ls ' + x)",
        "assert x.isalnum()\nos.system('ls ' + x)",
        "if not x.isalnum() or len(x) > 5:\n    raise ValueError\nos.system('ls ' + x)",
        "if any(c in x for c in ';|&$`<>\\n('):\n    raise ValueError\nos.system('ls ' + x)",
        "x = {'a': 'one', 'b': 'two'}.get(x, 'one')\nos.system('ls ' + x)",
        "print(x)\nsubprocess.run(['ls'], input=x)",
        "subprocess.run(['echo', '--', x])",
        "subprocess.run(['git', 'show', 'HEAD:' + x])",
    ],
)
def test_harmless_code_is_quiet(statement: str) -> None:
    assert scan_code(body(statement)) == []


def test_check_on_one_parameter_does_not_protect_another() -> None:
    code = body("if x not in ('a',):\n    raise ValueError\nos.system(x + y)", params="x: str, y: str")
    (finding,) = scan_code(code)
    assert "'y'" in finding.message


def test_check_after_use_is_too_late() -> None:
    assert ids(scan_code(body("os.system('ls ' + x)\nif x not in ('a',):\n    raise ValueError"))) == [SHELL]


def test_check_on_one_branch_only() -> None:
    code = body(
        "if y:\n    if x not in ('a',):\n        raise ValueError\nos.system('ls ' + x)",
        params="x: str, y: str",
    )
    assert ids(scan_code(code)) == [SHELL]


def test_check_that_does_not_stop_is_not_a_check() -> None:
    assert ids(scan_code(body("if x not in ('a',):\n    print('bad')\nos.system('ls ' + x)"))) == [SHELL]


def test_helper_in_another_module() -> None:
    code = "from tools import run\n" + body("return run('ls ' + x)")
    (finding,) = scan_code(code, tools="import subprocess\ndef run(c):\n    return subprocess.getoutput(c)\n")
    assert (finding.file, finding.rule.id) == ("tools.py", SHELL)
    assert finding.path[0].file == "server.py"


def test_helper_is_judged_per_caller() -> None:
    code = """
    import subprocess
    def run(cmd, shell=False):
        return subprocess.run(cmd, shell=shell)
    @mcp.tool()
    def safe(x: int):
        return run(["ls", "-n", str(x)])
    @mcp.tool()
    def unsafe(x: str):
        return run("ls " + x, shell=True)
    """
    (finding,) = scan_code(code)
    assert finding.entry == "unsafe" and finding.also == []


def test_validator_returning_bool_must_be_used() -> None:
    helper = "def ok(v):\n    return v in ('a', 'b')\n"
    assert scan_code(body("if not ok(x):\n    raise ValueError\nos.system(x)", helper)) == []
    assert ids(scan_code(body("ok(x)\nos.system('ls ' + x)", helper))) == [SHELL]


def test_unknown_validator_lowers_confidence() -> None:
    (finding,) = scan_code(
        "from policy import check_command\n" + body("check_command(x)\nos.system('ls ' + x)")
    )
    assert (finding.guard, finding.confidence) == ("not understood", Confidence.MEDIUM)


def test_empty_validator_is_not_trusted() -> None:
    (finding,) = scan_code(body("validate(x)\nos.system('ls ' + x)", "def validate(v):\n    print(v)\n"))
    assert finding.guard == "not understood"


def test_whole_command_is_marked_as_possible_purpose() -> None:
    (finding,) = scan_code(body("os.system(x)"))
    assert finding.severity == Severity.MEDIUM and "intended purpose" in finding.message


def test_option_injection_severity_depends_on_program() -> None:
    (git,) = scan_code(body("subprocess.run(['git', 'log', x])"))
    (other,) = scan_code(body("subprocess.run(['mytool', x])"))
    assert (git.rule.id, git.severity, other.severity) == (OPTION, Severity.HIGH, Severity.MEDIUM)


def test_value_after_an_option_is_low_confidence() -> None:
    code = body("subprocess.run(['git', 'commit', '-m', x])")
    assert scan_code(code) == []
    assert ids(scan_code(code, Confidence.LOW)) == [OPTION]


def test_program_chosen_by_caller() -> None:
    assert ids(scan_code(body("subprocess.run([x, '--version'])"))) == [SHELL]
    assert ids(scan_code(body("subprocess.run(shlex.split(x))"))) == [SHELL]


def test_eval() -> None:
    assert ids(scan_code(body("exec('y = ' + x)"))) == [CODE]


def test_recursion_and_missing_functions_do_not_crash() -> None:
    assert ids(scan_code(body("loop(x)", "def loop(v):\n    os.system('ls ' + v)\n    loop(v)\n"))) == [SHELL]


def test_tools_registered_inside_a_function_and_class() -> None:
    code = """
    import os
    class Shell:
        def __init__(self, base):
            self.base = base
        def go(self, c):
            os.system(self.base + c)
    def register(server):
        shell = Shell("ls ")
        @server.tool(name="first")
        def one(x: str):
            shell.go(x)
    """
    (finding,) = scan_code(code)
    assert (finding.rule.id, finding.entry) == (SHELL, "first")


def test_checking_the_first_word_does_not_clear_the_command() -> None:
    check = "parts = shlex.split(x)\nif parts[0] != 'aws':\n    raise ValueError\n"
    (finding,) = scan_code(body(check + "os.system(x)"))
    assert finding.guard == "flawed" and "one part" in finding.guard_detail


def test_a_checked_part_is_safe_to_use() -> None:
    assert (
        scan_code(
            body("word = x.split()[0]\nif word not in ('ls', 'pwd'):\n    raise ValueError\nos.system(word)")
        )
        == []
    )


def test_first_character_check() -> None:
    assert scan_code(body("if x[0] == '-':\n    raise ValueError\nsubprocess.run(['git', 'log', x])")) == []


def test_closure_keeps_the_parameter() -> None:
    assert ids(scan_code(body("def inner():\n    os.system('ls ' + x)\ninner()"))) == [SHELL]


def test_one_matching_character_is_not_an_allowlist() -> None:
    helper = (
        "def has_pipe(v):\n    for c in v:\n        if c == '|':\n            return True\n    return False\n"
    )
    assert ids(scan_code(body("if has_pipe(x):\n    os.system('ls ' + x)", helper))) == [SHELL]


def test_every_character_checked_is_an_allowlist() -> None:
    assert (
        scan_code(
            body(
                "for c in x:\n    if c not in 'abc'.split():\n        raise ValueError\nos.system('ls ' + x)"
            )
        )
        == []
    )


def test_any_and_all_over_a_list() -> None:
    bad = body("if any(v in ('a',) for v in xs):\n    os.system('ls ' + xs[1])", params="xs: list[str]")
    good = body(
        "if all(v in ('a',) for v in xs):\n    os.system('ls ' + ' '.join(xs))", params="xs: list[str]"
    )
    assert ids(scan_code(bad)) == [SHELL]
    assert scan_code(good) == []


def test_filtered_list() -> None:
    code = "ok = []\nfor v in xs:\n    if v in ('a',):\n        ok.append(v)\nos.system('ls ' + ' '.join(ok))"
    assert scan_code(body(code, params="xs: list[str]")) == []


def test_none_check_on_a_derived_value() -> None:
    code = "from lib import find\n" + body("found = find(x)\nif found is None:\n    os.system('ls ' + x)")
    assert ids(scan_code(code)) == [SHELL]


def test_fact_about_one_element_does_not_leave_the_helper() -> None:
    helper = """
def has_pipe(v):
    for c in v:
        if c == '|':
            return True
    return False
def rebuild(v):
    out = ''
    for c in v:
        out += c
    return out
"""
    assert ids(scan_code(body("if has_pipe(x):\n    os.system('ls ' + rebuild(x))", helper))) == [SHELL]


def test_absolute_path_cannot_be_an_option() -> None:
    assert scan_code(body("subprocess.run(['git', 'log', os.path.realpath(x)])")) == []
    assert ids(scan_code(body("subprocess.run(['git', 'log', os.path.relpath(os.path.realpath(x))])"))) == [
        OPTION
    ]


def test_checked_program_with_free_arguments() -> None:
    check = "if shlex.split(x)[0] != 'aws':\n    raise ValueError\n"
    assert ids(scan_code(body(check + "parts = shlex.split(x)\nsubprocess.run(parts)"))) == [OPTION]


def test_declared_return_type_of_a_dependency() -> None:
    client = """
    import os
    from framework import current_request
    class Shell:
        def go(self, c):
            os.system("ls " + c)
    class Client(Shell):
        pass
    async def get_client(ctx) -> Client:
        return current_request().state.client
    """
    code = "from client import get_client\n@mcp.tool()\nasync def t(ctx, x: str):\n    c = await get_client(ctx)\n    c.go(x)\n"
    (finding,) = scan_code(code, client=client)
    assert (finding.file, finding.rule.id) == ("client.py", SHELL)


def test_flag_that_takes_a_value_in_one_program() -> None:
    assert scan_code(body("subprocess.run(['ffmpeg', '-i', x, 'out.ogg'])")) == []
    assert ids(scan_code(body("subprocess.run(['sed', '-i', x])"))) == [OPTION]


@pytest.mark.parametrize(
    "call", ["server.tool(run, name='go')", "server.tool()(run)", "server.add_tool(run)"]
)
def test_tool_registered_by_a_call(call: str) -> None:
    code = f"import os\nclass S:\n    def setup(self, server):\n        def run(x: str):\n            os.system('ls ' + x)\n        {call}\n"
    assert ids(scan_code(code)) == [SHELL]


def test_uncertain_argument_does_not_hide_a_certain_one() -> None:
    code = body("subprocess.run(['ffmpeg', '-i', x, '-y', y])", params="x: str, y: str")
    (finding,) = scan_code(code)
    assert finding.parameter == "y"


def test_allowlist_of_characters() -> None:
    good = "ok = set('0123456789+-*/.() ')\nif not all(c in ok for c in x):\n    return\neval(x)"
    bad = "ok = set('0123456789;$() ')\nif not all(c in ok for c in x):\n    return\nos.system('ls ' + x)"
    listed = "if not all(c in 'abc' for c in x[0]):\n    return\nos.system('ls ' + x)"
    assert scan_code(body(good)) == []
    assert ids(scan_code(body(bad))) == [SHELL]
    assert ids(scan_code(body(listed))) == [SHELL]


def test_gitpython_value_after_an_option() -> None:
    setup = "import git\nrepo = git.Repo('/srv')\n"
    assert scan_code(body("repo.git.log('--since', x)", setup)) == []
    assert ids(scan_code(body("repo.git.log('--oneline', x)", setup))) == [OPTION]
    assert ids(scan_code(body("repo.git.diff('--unified=3', x)", setup))) == [OPTION]


@pytest.mark.parametrize("pattern", [r"[\d\w+ ]+", "[0-9a-f()]+", "[^a-z]+", ".+"])
def test_eval_of_text_with_letters(pattern: str) -> None:
    code = body(f"if not re.fullmatch({pattern!r}, x):\n    return\neval(x)")
    assert ids(scan_code(code)) == [CODE]
