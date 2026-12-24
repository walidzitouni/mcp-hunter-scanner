"""Run MCP Hunter on real servers before and after a published fix.

The repositories are read, never installed or run. Usage: python benchmark/run.py dev|heldout [--verbose]
"""

from __future__ import annotations

import json
import subprocess
import sys
import tarfile
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from pathlib import Path
from typing import Any

from mcp_hunter.models import Confidence, Finding
from mcp_hunter.scanner import scan

HERE = Path(__file__).parent
WORK = HERE / "work"
RULES = {"CMDI": {"MCPH-CMD-001", "MCPH-CMD-002", "MCPH-CMD-003"}, "PATH": {"MCPH-PATH-001"}}
TOLERANCE = 3


def unpack(commit: str) -> Path:
    """Extract only Python files from a downloaded snapshot."""
    target = WORK / "src" / commit[:12]
    if not target.exists():
        with tarfile.open(WORK / "tar" / f"{commit}.tgz") as archive:
            members = [m for m in archive if m.isfile() and m.name.endswith(".py") and m.size < 2_000_000]
            partial = target.with_name(target.name + ".partial")
            archive.extractall(partial, members=members, filter="data")
        partial.rename(target)  # an interrupted run never leaves a folder that looks complete
    return next(p for p in target.iterdir() if p.is_dir())


def touches(finding: Finding, label: dict[str, Any]) -> bool:
    """The alert is at the labelled line, or its data path passes through it."""
    if finding.rule.id not in RULES[label["class"]]:
        return False
    places = [(finding.file, finding.line), *((s.file, s.line) for s in finding.path)]
    return any(f == label["file"] and abs(n - label["line"]) <= TOLERANCE for f, n in places)


def same_problem(before: Finding, after: Finding) -> bool:
    """Same kind of weakness, tool and parameter. The line may differ: moving a bug does not fix it."""
    return (
        before.rule.id[:8] == after.rule.id[:8]
        and (before.entry in (after.entry, *after.also) or after.entry in before.also)
        and before.parameter == after.parameter
    )


def describe(finding: Finding) -> str:
    return (
        f"{finding.confidence.name} {finding.severity.name} {finding.rule.id} {finding.file}:{finding.line} "
        f"[{finding.guard}] {finding.message} | {finding.evidence.strip()[:120]}"
    )


def evaluate(case: dict[str, Any]) -> dict[str, Any]:
    before = scan(unpack(case["vulnerable"]), Confidence.LOW)
    after = scan(unpack(case["fixed"]), Confidence.LOW)
    labels = []
    for label in case["expected"]:
        hits = [f for f in before.findings if touches(f, label)]
        best = max(hits, key=lambda f: f.confidence, default=None)
        still = max(
            (f for f in after.findings if best and same_problem(best, f)),
            key=lambda f: f.confidence,
            default=None,
        )
        labels.append(
            {
                "label": f"{label['class']} {label['file']}:{label['line']}",
                "found": best.confidence.name if best else None,
                "guard": best.guard if best else None,
                "after_fix": still.confidence.name if still else None,
                "after_detail": describe(still) if still else None,
            }
        )
    counts = {
        name: {
            kind: sum(f.confidence >= Confidence.MEDIUM and f.rule.id[5:8] == kind for f in result.findings)
            for kind in ("CMD", "PAT", "POI")
        }
        for name, result in (("before", before), ("after", after))
    }
    return {
        "id": case["id"],
        "cve": case["cve"],
        "labels": labels,
        "alerts": counts,
        "entries": before.entry_points,
        "texts": before.texts,
        "notes": before.notes,
        "before": [describe(f) for f in before.findings],
        "after": [describe(f) for f in after.findings],
    }


def main() -> None:
    split = sys.argv[1]
    name = next((a.split("=", 1)[1] for a in sys.argv if a.startswith("--name=")), split)
    cases = [c for c in json.loads((HERE / "cases.json").read_text("utf-8"))["cases"] if c["split"] == split]
    commits = sorted({c[key] for c in cases for key in ("vulnerable", "fixed")})
    with ThreadPoolExecutor(6) as threads:  # each snapshot once: several cases can share one
        list(threads.map(unpack, commits))
    with ProcessPoolExecutor(6) as pool:
        results = list(pool.map(evaluate, cases))
    for result in results:
        print(
            f"\n{result['id']}: {result['entries']} entry points, {result['texts']} texts, "
            f"alerts {result['alerts']}"
        )
        for label in result["labels"]:
            print("  ", label)
        if "--verbose" in sys.argv:
            print("\n".join("     " + d for d in [*result["notes"][:5], *result["after"][:40]]))
    labels = [x for r in results for x in r["labels"]]
    shown = [x for x in labels if x["found"] in ("MEDIUM", "HIGH")]
    quiet = [x for x in shown if x["after_fix"] not in ("MEDIUM", "HIGH")]
    print(f"\n{split}: found {len(shown)}/{len(labels)} labelled sinks at default confidence, "
          f"{sum(x['found'] is not None for x in labels)}/{len(labels)} including low; "
          f"silent after the fix {len(quiet)}/{len(shown)}")  # fmt: skip
    # Full details stay in the ignored folder: an alert that is not a known CVE could be an unpatched bug.
    (WORK / f"{split}.json").write_text(json.dumps(results, indent=1), "utf-8")
    public = [
        {
            "id": r["id"],
            "cve": r["cve"],
            "entry_points": r["entries"],
            "texts": r["texts"],
            "alerts": r["alerts"],
            "labels": [{k: v for k, v in x.items() if k != "after_detail"} for x in r["labels"]],
        }
        for r in results
    ]
    commit = subprocess.run(
        ["git", "rev-parse", "HEAD"], capture_output=True, text=True, cwd=HERE
    ).stdout.strip()
    changed = subprocess.run(
        ["git", "status", "--porcelain", "--", "../src", "run.py"], capture_output=True, text=True, cwd=HERE
    ).stdout
    commit += "-dirty" if changed.strip() else ""
    (HERE / "results").mkdir(exist_ok=True)
    (HERE / "results" / f"{name}.json").write_text(
        json.dumps({"scanner_commit": commit, "split": split, "cases": public}, indent=1) + "\n",
        "utf-8",
        newline="\n",
    )


if __name__ == "__main__":
    main()
