"""Command injection: shell commands (CWE-78), command-line options (CWE-88) and eval (CWE-95).

Option injection needs no shell. In ["git", "diff", ref], a ref of "--output=x" is still one argument, but
git reads it as an option. So a list of arguments is not automatically safe.
"""

from __future__ import annotations

from collections.abc import Iterator

from mcp_hunter import rules
from mcp_hunter.detectors.common import build
from mcp_hunter.guards import NO_NAMES
from mcp_hunter.models import Confidence, Finding, Severity
from mcp_hunter.taint import Call
from mcp_hunter.values import OPTION, SHELL, UNSET, Value

ALWAYS_SHELL = frozenset(
    (
        "os.system os.popen subprocess.getoutput subprocess.getstatusoutput "
        "asyncio.create_subprocess_shell asyncio.subprocess.create_subprocess_shell "
        "anyio.run_process_shell"
    ).split()
)
PROCESS = frozenset(f"subprocess.{n}" for n in ("run", "call", "check_call", "check_output", "Popen")) | {
    "anyio.run_process",
    "anyio.open_process",
}
SPREAD_ARGUMENTS = frozenset({"asyncio.create_subprocess_exec", "asyncio.subprocess.create_subprocess_exec"})
EXEC_LIST = {"os.execv": 1, "os.execvp": 1, "os.execve": 1, "os.execvpe": 1, "os.spawnv": 2, "os.spawnvp": 2}
EVALUATORS = frozenset({"builtins.eval", "builtins.exec"})
SHELLS = frozenset(
    ["sh", "bash", "zsh", "dash", "ksh", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh"]
)
SHELL_FLAGS = frozenset({"-c", "/c", "/C", "-Command", "-command", "-lc", "-ic", "/k"})
RISKY_PROGRAMS = frozenset(
    (
        "git tar find ssh scp rsync curl wget zip 7z ffmpeg docker kubectl npm npx pip uv uvx node "
        "python python3 awk sed man less vim psql mysql sqlite3 gh hg svn helm terraform"
    ).split()
)
"""Programs with options that write files or run other programs."""
EXCEPTIONS = frozenset({("ffmpeg", "-i"), ("ffprobe", "-i"), ("ssh", "-i")})
"""Flags that take a value in these programs, although they usually do not."""
FLAGS_WITHOUT_VALUE = frozenset(
    (
        "--oneline --stat --cached --staged --hard --soft --quiet --verbose --force --all --recursive "
        "--json --name-only --no-pager --porcelain --short --amend -v -q -f -a -r -R -s -l -L -y -i"
    ).split()
)


def inspect(call: Call) -> Iterator[Finding]:
    name = call.name
    if name in ALWAYS_SHELL:
        yield from _shell(call, call.arg(0, "cmd", "command"))
    elif name in PROCESS:
        command = call.arg(0, "args", "command")
        shell = call.kwargs.get("shell")
        if command is None:
            return
        if shell is not None and shell.const is not UNSET and shell.const:
            yield from _shell(call, command)
        elif shell is not None and shell.const is UNSET and command.items is None:
            yield from _shell(call, command, Confidence.MEDIUM)
        else:
            yield from _arguments(call, command)
    elif name in SPREAD_ARGUMENTS:
        yield from _argv(call, list(call.args))
    elif name in EXEC_LIST:
        program, command = call.arg(EXEC_LIST[name] - 1), call.arg(EXEC_LIST[name])
        if program is not None and program.labels:
            yield from _program(call, program)
        elif command is not None:
            yield from _arguments(call, command)
    elif name in EVALUATORS:
        code = call.arg(0)
        if code is not None and code.labels:
            facts = [code.facts | call.facts.get(label, frozenset()) for label in code.labels]
            if all(NO_NAMES in f for f in facts):
                return
            finding = build(call, rules.CODE, code, SHELL, "is evaluated as Python code", Severity.CRITICAL)
            if finding is not None:
                finding.severity = Severity.CRITICAL
                yield finding
    elif (call.receiver is not None and call.receiver.has("git_command")) or name.startswith(
        "git.Repo().git."
    ):
        yield from _git(call)


def _shell(call: Call, command: Value | None, confidence: Confidence = Confidence.HIGH) -> Iterator[Finding]:
    if command is None:
        return
    if command.items:
        command = command.items[0]
    if not command.labels:
        return
    finding = build(
        call,
        rules.SHELL,
        command,
        SHELL,
        "is part of a command run by a shell",
        Severity.CRITICAL,
        confidence,
    )
    if finding is not None:
        yield finding
        return
    if command.has("new_word") and any("shlex.quote" in f.text for f in command.facts):
        # Quoting stops shell syntax, but the program still sees a value that may start with '-'.
        yield from _option(call, command, "", Confidence.MEDIUM)


def _program(call: Call, program: Value) -> Iterator[Finding]:
    first_word = [call.facts.get(f"{label}[0]", frozenset()) for label in program.labels]
    if (program.has("argv") or program.has("splat")) and all(
        any(SHELL in f.clears for f in facts) for facts in first_word
    ):
        # The program name was checked. The other words of the caller's command line are still free.
        yield from _option(call, program, "", Confidence.MEDIUM)
        return
    finding = build(call, rules.SHELL, program, SHELL, "chooses which program is started", Severity.CRITICAL)
    if finding is not None:
        yield finding


def _arguments(call: Call, command: Value) -> Iterator[Finding]:
    if command.items is not None:
        yield from _argv(call, list(command.items))
    elif command.labels:
        if command.lead and not command.has("unknown_items"):
            yield from _program(call, command)
        else:
            yield from _option(call, command, "", Confidence.MEDIUM)


def _argv(call: Call, items: list[Value]) -> Iterator[Finding]:
    if not items:
        return
    if items[0].labels and items[0].lead:
        yield from _program(call, items[0])
        return
    program = str(items[0].const).replace("\\", "/").rsplit("/", 1)[-1] if items[0].is_text else ""
    if program in SHELLS:
        for index, item in enumerate(items[1:], 1):
            if item.is_text and item.const in SHELL_FLAGS and index + 1 < len(items):
                yield from _shell(call, items[index + 1])
                return
    for index, item in enumerate(items[1:], 1):
        previous = items[index - 1]
        if previous.is_text and previous.const == "--":
            return
        if not item.labels or not item.lead:
            continue
        confidence = Confidence.HIGH if program in RISKY_PROGRAMS else Confidence.MEDIUM
        if previous.is_text and _takes_value(program, previous.const):
            confidence = Confidence.LOW  # probably the value of the previous option
        yield from _option(call, item, program, confidence)  # the scanner keeps the most certain one


def _takes_value(program: str, option: str) -> bool:
    """In ['--since', x], x is probably the value of --since and not an option of its own."""
    known_flag = option in FLAGS_WITHOUT_VALUE and (program, option) not in EXCEPTIONS
    return option.startswith("-") and "=" not in option and not known_flag


def _option(call: Call, value: Value, program: str, confidence: Confidence) -> Iterator[Finding]:
    if value.has("rooted"):
        return  # an absolute path starts with '/' or a drive letter
    severity = Severity.HIGH if program in RISKY_PROGRAMS else Severity.MEDIUM
    target = f"'{program}'" if program else "a program"
    finding = build(
        call,
        rules.OPTION,
        value,
        OPTION,
        f"is an argument of {target} and may start with '-'",
        severity,
        confidence,
    )
    if finding is not None:
        finding.severity = severity
        finding.message = finding.message.split(" The whole value", 1)[0]
        yield finding


def _git(call: Call) -> Iterator[Finding]:
    """GitPython: repo.git.diff(x) runs 'git diff x'."""
    values = [v for a in call.args for v in (a.items if a.items is not None else (a,))]
    for index, value in enumerate(values):
        if index and values[index - 1].is_text and values[index - 1].const == "--":
            return
        if value.labels and (value.lead or value.has("splat")):
            previous = values[index - 1] if index else None
            follows_option = previous is not None and previous.is_text and _takes_value("git", previous.const)
            yield from _option(call, value, "git", Confidence.LOW if follows_option else Confidence.HIGH)
