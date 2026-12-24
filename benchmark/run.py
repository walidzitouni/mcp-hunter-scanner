"""Run MCP Hunter on real servers before and after a published fix.

The repositories are read, never installed or run. Usage: python benchmark/run.py dev|heldout [--verbose]
"""

from __future__ import annotations

import json
import sys
import tarfile
from concurrent.futures import ProcessPoolExecutor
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
            archive.extractall(target, members=members, filter="data")
    return next(p for p in target.iterdir() if p.is_dir())


def touches(finding: Finding, label: dict[str, Any]) -> bool:
    """The alert is at the labelled line, or its data path passes through it."""
    if finding.rule.id not in RULES[label["class"]]:
        return False
    places = [(finding.file, finding.line), *((s.file, s.line) for s in finding.path)]
    return any(f == label["file"] and abs(n - label["line"]) <= TOLERANCE for f, n in places)


def evaluate(case: dict[str, Any]) -> dict[str, Any]:
    before = scan(unpack(case["vulnerable"]), Confidence.LOW)
    after = scan(unpack(case["fixed"]), Confidence.LOW)
    labels = []
    for label in case["expected"]:
        hits = [f for f in before.findings if touches(f, label)]
        best = max(hits, key=lambda f: f.confidence, default=None)
        still = None
        if best is not None:
            same = [f for f in after.findings if f.rule == best.rule and f.evidence == best.evidence]
            same = [f for f in same if f.file == best.file]
            still = max(same, key=lambda f: f.confidence, default=None)
        labels.append(
            {
                "label": f"{label['class']} {label['file']}:{label['line']}",
                "found": best.confidence.name if best else None,
                "guard": best.guard if best else None,
                "after_fix": still.confidence.name if still else None,
                "after_guard": still.guard if still else None,
            }
        )
    count = {
        k: sum(f.confidence >= Confidence.MEDIUM and f.rule.id[5:8] in ("CMD", "PAT") for f in r.findings)
        for k, r in (("before", before), ("after", after))
    }
    detail = [
        f"{f.confidence.name} {f.rule.id} {f.file}:{f.line} [{f.guard}] {f.message}" for f in before.findings
    ]
    return {
        "id": case["id"],
        "cve": case["cve"],
        "labels": labels,
        "alerts": count,
        "entries": before.entry_points,
        "notes": before.notes,
        "detail": detail,
    }


def main() -> None:
    split = sys.argv[1]
    cases = [c for c in json.loads((HERE / "cases.json").read_text("utf-8"))["cases"] if c["split"] == split]
    with ProcessPoolExecutor(6) as pool:
        results = list(pool.map(evaluate, cases))
    for result in results:
        print(f"\n{result['id']}: {result['entries']} entry points, alerts {result['alerts']}")
        for label in result["labels"]:
            print("  ", label)
        if "--verbose" in sys.argv:
            print("\n".join("     " + d for d in [*result["notes"][:5], *result["detail"][:40]]))
    labels = [x for r in results for x in r["labels"]]
    shown = [x for x in labels if x["found"] in ("MEDIUM", "HIGH")]
    quiet = [x for x in shown if x["after_fix"] not in ("MEDIUM", "HIGH")]
    print(f"\n{split}: found {len(shown)}/{len(labels)} labelled sinks at default confidence, "
          f"{sum(x['found'] is not None for x in labels)}/{len(labels)} including low; "
          f"silent after the fix {len(quiet)}/{len(shown)}")  # fmt: skip
    (WORK / f"{split}.json").write_text(json.dumps(results, indent=1), "utf-8")


if __name__ == "__main__":
    main()
