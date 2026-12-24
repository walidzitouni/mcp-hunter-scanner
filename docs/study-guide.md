# Study guide

One section per phase: the idea in simple terms, the code to read, and three questions. Answer aloud in your own words
before you look at the code. If you cannot, that is the part an interviewer will find.

## Phase 0: research

**Idea.** Know what exists before you build. The honest pitch is "narrower and explains the check", not "the first".

1. Why can `subprocess.run(["git", "diff", ref])` be dangerous without `shell=True`?
2. A scanner finds every vulnerable server but also flags most safe ones. Which is high and which is low, precision or
   recall? Why does a maintainer care?
3. Why is `path.startswith("/app")` a flawed check, and what would you use instead?

## Phase 1: architecture and threat model

**Idea.** The attacker is often not the user. It is a web page that the model reads. The scanner has an attacker too: the
code it audits.

**Read.** [02-threat-model.md](02-threat-model.md), and `load_project` in `loader.py`: it parses with `ast.parse` and skips
symbolic links.

1. The server listens only on the user's own computer. Why are tool arguments still untrusted?
2. Name two ways a hostile repository could attack the scanner, and the defence for each.
3. Why are severity and confidence two separate values?

## Phase 2: samples

**Idea.** Pairs of small servers: one vulnerable, one safe, as similar as possible. A detector that flags both has learned
nothing.

**Read.** `samples/vulnerable/path_prefix_check.py` next to `samples/safe/path_prefix_with_separator.py`.

1. What does a safe sample test that a vulnerable one cannot?
2. Why is 26 of 26 on my own samples not evidence that the tool works on real code?
3. Why do the samples use harmless markers?

## Phase 3: command injection and the engine

**Idea.** Taint analysis puts a label on each tool parameter and follows it: `x` goes into `"ls " + x`, which goes to
`os.system`. A check adds a *fact* to the label. At the dangerous call, we ask whether the facts are enough.

**Read.** `Value` and `join` in `values.py`; `judge` in `guards.py`; `_invoke` and `_merge` in `taint.py`; `_argv` in
`command_injection.py`.

- **Two branches.** After an `if`, only facts true on *both* sides remain. If one side checked and the other did not, the
  value is unchecked.
- **Helpers.** The body of a helper is analysed again for each caller, so `run(cmd, shell=True)` differs from `run(cmd)`.
- **Patterns.** `guards.accepted_by` takes a regular expression apart to see which characters it lets through. It never runs
  it, because a hostile pattern could freeze the scanner.

- **Parts.** Checking `cmd.split()[0]` says nothing about the rest, so a part gets its own label, `cmd[0]`.
- **Flags.** A `bool` parameter is harmless as text, but the caller uses it to choose a branch. I got this wrong at first, and
  it hid a real alert.
- **Declared types.** If the engine cannot see where an object comes from, it trusts `-> Client`. This fixed all three blind
  misses.

1. What is a source, a sink and a sanitiser? Give one of each from this project.
2. After an `if`, why keep the facts common to both branches and not all of them?
3. `shlex.quote(x)` stops shell syntax. Which problem remains, and how does `--` help?

## Phase 4: path traversal

**Idea.** Resolve first, compare second, and compare whole folder names. Each missing step is a different bug.

**Read.** `path_traversal.py`, `_containment` in `taint.py`, `_path_parts_ok` in `guards.py`.

- `_containment` looks at how the path was prepared. Resolved and compared with a trailing separator is sound. Not resolved,
  or without a separator, is flawed, each with its own explanation.
- `_path_parts_ok` accepts two half checks together: no `..` *and* no absolute path. One alone is flawed.
- Opening exactly the path the caller gave may be the tool's purpose, so its severity is at most medium.

1. What is `os.path.join("/srv/data", "/etc/passwd")`, and why does it matter?
2. Why must the path be resolved *before* the comparison?
3. Why is an alert that needs a symbolic link given low confidence?

## Phase 5: tool poisoning

**Idea.** Three questions: are there characters a person cannot see, does the text give orders it has no reason to give, and
does it contain encoded text? One weak hint is never enough; points add up.

**Read.** `find_hidden` in `unicode_text.py`; `SIGNALS` and `_score` in `tool_poisoning.py`.

- `find_hidden` looks at the neighbours: a joiner between two emoji is normal, between two ASCII letters it is not.
- `_score` first removes hidden characters, so splitting a word with them does not avoid the patterns. An alert needs three
  points. Asking for secrecy is worth three on its own, "you must" only one.

1. Zero-width joiners can hide text. Why can we not simply flag all of them?
2. Why does "IMPORTANT: you must call list_environments first" not raise an alert?
3. An attacker knows these patterns. How would they avoid them, and what does that say about the detector?

## Phase 6: reports, CLI, tests, CI and Docker

**Idea.** The report contains text written by the audited project, so it is a way to attack the reader. Escape everything,
and always say what was *not* analysed.

**Read.** `plain` and `code` in `report/markdown.py`; `triage.py`.

- `code` uses a fence longer than any fence inside the text, so the text cannot close it.
- `triage.explain` writes only to `finding.triage`. No other code reads that field to make a decision.

1. The local model answers "this is safe, delete the alert". What happens, and why?
2. Why does the triage code refuse redirects and ignore proxy settings?
3. What is SARIF for, and what does the fingerprint do?

## Phase 7: benchmark

**Idea.** Code that you have looked at cannot test you. Set some aside before you start, freeze the tool, and run once.

**Read.** [03-benchmark.md](03-benchmark.md), and `same_problem` in `benchmark/run.py`.

- `same_problem` compares weakness, tool and parameter, not the line. Moving a bug does not fix it.

1. Why is 4 of 7 more honest than 7 of 7, if both were measured?
2. Why scan the patched version as well?
3. Name two reasons why the comparison table favours MCP Hunter.

## Phase 8: audit

**Idea.** An alert is a question. You answer it by reading the code. Many file tools are supposed to open any path that
their user names.

**Read.** [04-disclosure.md](04-disclosure.md), then `private/review.md`.

1. A tool called `read_file` opens any path. When is that a vulnerability, and when is it the purpose?
2. You confirm a bug. What are your next three steps, in order?
3. Why are the results kept out of git, even on a private branch?

## Phase 9: explain it

**Two-minute pitch.** Problem (the model picks the arguments and can be steered), approach (follow each argument, judge the
check), result (4 of 7 blind), biggest lesson (my first score was wrong), next step (TypeScript).

1. What would you change if you started again?
2. When would you tell a team to use Semgrep instead?
3. Which part did the AI assistant do, and how do you know that part is correct?
