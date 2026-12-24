"""Scan downloaded snapshots and write reports plus a review sheet to the ignored 'private' folder.

Usage: python tools/audit.py <folder with owner__repo.tgz files and list.txt>
Nothing from the snapshots is installed or run.
"""

from __future__ import annotations

import sys
import tarfile
import time
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

from mcp_hunter.models import Confidence, ScanResult
from mcp_hunter.report import render_json, render_markdown
from mcp_hunter.report.markdown import code, plain
from mcp_hunter.scanner import scan

ORDER = ("flawed", "none", "not understood", "conditional")
PRIVATE = Path(__file__).parent.parent / "private"
SHEET = """# Manual review sheet

Private. Do not commit, share or post this file. Each row is an alert, not a vulnerability.

For every alert, answer in the last columns:

1. Can a tool caller really set this value? Follow the data path in the code.
2. Is there a check the scanner missed or misjudged?
3. Is this what the tool is meant to do, and does the documentation say so?
4. Who gains what they did not already have? A local tool that reads its own user's files is often by design.

Only "yes, no, no, someone" is a candidate. Then read the project's SECURITY.md and report privately.

| # | Repository | Commit | Alert | Where | Tool | Verdict (you) | Reason (you) |
|---|---|---|---|---|---|---|---|
"""


def work(job: tuple[Path, str]) -> tuple[str, ScanResult, float]:
    archive, name = job
    target = archive.parent / "src" / name
    if not target.exists():
        partial = target.with_name(name + ".partial")
        with tarfile.open(archive) as tar:
            members = [
                m for m in tar if m.isfile() and m.name.endswith((".py", ".ts")) and m.size < 2_000_000
            ]
            tar.extractall(partial, members=members, filter="data")
        partial.rename(target)
    start = time.perf_counter()
    root = next(p for p in target.iterdir() if p.is_dir())
    return name, scan(root, Confidence.MEDIUM), time.perf_counter() - start


def main() -> None:
    folder = Path(sys.argv[1])
    commits = {
        line.split()[0].replace("/", "__"): line.split()[1]
        for line in (folder / "list.txt").read_text("utf-8").splitlines()
    }
    jobs = [(p, p.stem) for p in sorted(folder.glob("*.tgz")) if commits.get(p.stem, "None") != "None"]
    PRIVATE.mkdir(exist_ok=True)
    rows: list[tuple[int, str]] = []
    with ProcessPoolExecutor(6) as pool:
        for name, result, seconds in pool.map(work, jobs):
            (PRIVATE / f"{name}.md").write_text(render_markdown(result), "utf-8", newline="\n")
            (PRIVATE / f"{name}.json").write_text(render_json(result), "utf-8", newline="\n")
            print(
                f"{name}: {result.files_scanned} files, {result.entry_points} entry points, "
                f"{result.texts} texts, {len(result.findings)} alerts, {result.hidden} hidden, "
                f" {seconds:.1f}s, {len(result.notes)} notes"
            )
            for f in result.findings:
                where = code(f"{f.file}:{f.line}")
                label = f"{f.rule.id} {f.severity.name.lower()}/{f.confidence.name.lower()}, check: {f.guard}"
                repo = name.replace("__", "/")
                row = f"{repo} | {commits[name][:10]} | {label} | {where} | {plain(f.entry)} | | |"
                rows.append((ORDER.index(f.guard) if f.guard in ORDER else len(ORDER), row))
    rows.sort(key=lambda r: r[0])  # flawed checks first: they are the most likely to be real
    lines = [f"| {n} | {row}" for n, (_, row) in enumerate(rows, 1)]
    sheet = PRIVATE / "review.md"
    if sheet.exists():
        sheet = PRIVATE / f"review-{time.strftime('%Y%m%d-%H%M%S')}.md"  # never overwrite your notes
    sheet.write_text(SHEET + "\n".join(lines) + "\n", "utf-8", newline="\n")
    print(f"{len(rows)} alerts to review in {sheet}")


if __name__ == "__main__":
    main()
