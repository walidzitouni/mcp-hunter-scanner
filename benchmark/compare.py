"""Run Semgrep rule sets on the same snapshots and score every tool by the same simple rule.

Semgrep's open-source engine analyses one file at a time, so each distinct file is scanned once and the
results are mapped back to every snapshot that contains it.

Usage: python benchmark/compare.py name=path-or-registry-id [...] [--reuse]
--reuse keeps the stored Semgrep results and only refreshes the MCP Hunter column.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
from collections import defaultdict
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from pathlib import Path
from typing import Any

from run import HERE, RULES, TOLERANCE, WORK, unpack

from mcp_hunter.loader import load_project
from mcp_hunter.scanner import scan

UNIQUE = WORK / "unique"
BATCHES = 6


def collect(commit: str) -> dict[str, str]:
    """Relative file name to content hash, for exactly the files that MCP Hunter reads."""
    root = unpack(commit)
    found = {}
    for module in load_project(root).modules:
        data = (root / module.file).read_bytes()
        digest = hashlib.sha256(data).hexdigest()[:24]
        target = UNIQUE / str(int(digest[:2], 16) % BATCHES) / f"{digest}.py"
        if not target.exists():
            target.write_bytes(data)
        found[module.file] = digest
    return found


def semgrep(config: str, batch: int) -> dict[str, Any]:
    command = [
        "semgrep",
        "scan",
        "--metrics=off",
        "--disable-version-check",
        "--no-git-ignore",
        "--json",
        "-q",
    ]
    command += ["--timeout", "20", "-j", "2", "--config", config, "."]
    done = subprocess.run(command, capture_output=True, cwd=UNIQUE / str(batch), check=False)
    result: dict[str, Any] = json.loads(done.stdout)
    return result


def ours(commit: str) -> list[tuple[str, int, str]]:
    return [(f.file, f.line, f.rule.id) for f in scan(unpack(commit)).findings]


def main() -> None:
    cases = json.loads((HERE / "cases.json").read_text("utf-8"))["cases"]
    commits = sorted({c[k] for c in cases for k in ("vulnerable", "fixed")})
    shutil.rmtree(UNIQUE, ignore_errors=True)
    for batch in range(BATCHES):
        (UNIQUE / str(batch)).mkdir(parents=True)
    with ThreadPoolExecutor(6) as threads:
        list(threads.map(unpack, commits))
    with ProcessPoolExecutor(6) as pool:
        files = dict(zip(commits, pool.map(collect, commits), strict=True))
        alerts = {"mcp-hunter": dict(zip(commits, pool.map(ours, commits), strict=True))}
    print("distinct files:", len(list(UNIQUE.rglob("*.py"))))
    problems: dict[str, int] = {}
    previous = (
        json.loads((HERE / "results/comparison.json").read_text("utf-8")) if "--reuse" in sys.argv else {}
    )
    for argument in (a for a in sys.argv[1:] if "=" in a):
        name, config = argument.split("=", 1)
        if previous:
            alerts[name] = json.loads((WORK / f"semgrep-{name}.json").read_text("utf-8"))
            problems[name] = previous[name]["engine_errors"]
            continue
        with ThreadPoolExecutor(BATCHES) as threads:
            outputs = list(threads.map(lambda b, c=config: semgrep(c, b), range(BATCHES)))
        problems[name] = sum(len(o["errors"]) for o in outputs)
        by_file = defaultdict(list)
        for output in outputs:
            for r in output["results"]:
                by_file[Path(r["path"]).stem].append((r["start"]["line"], r["end"]["line"], r["check_id"]))
        alerts[name] = {
            c: [(f, line, rule) for f, h in files[c].items() for line, _, rule in by_file[h]] for c in commits
        }
        (WORK / f"semgrep-{name}.json").write_text(json.dumps(alerts[name]), "utf-8")

    summary: dict[str, Any] = {}
    for name, by_commit in alerts.items():
        hits: dict[str, list[str]] = {"dev": [], "heldout": []}
        for case in cases:
            for x in case["expected"]:
                near = any(
                    file == x["file"]
                    and abs(line - x["line"]) <= TOLERANCE
                    and (name != "mcp-hunter" or rule in RULES[x["class"]])
                    for file, line, rule in by_commit[case["vulnerable"]]
                )
                if near:
                    hits[case["split"]].append(f"{case['id']} {x['file']}:{x['line']}")
        summary[name] = {
            "found": hits,
            "alerts_on_vulnerable": sum(len(by_commit[c]) for c in {x["vulnerable"] for x in cases}),
            "alerts_on_fixed": sum(len(by_commit[c]) for c in {x["fixed"] for x in cases}),
            "engine_errors": problems.get(name, 0),
        }
        print(
            name,
            {k: len(v) for k, v in hits.items()},
            {k: v for k, v in summary[name].items() if k != "found"},
        )
    (HERE / "results").mkdir(exist_ok=True)
    (HERE / "results" / "comparison.json").write_text(
        json.dumps(summary, indent=1) + "\n", "utf-8", newline="\n"
    )


if __name__ == "__main__":
    main()
