# Semgrep MCP rule probe

Small files written for this project, with harmless markers. They are read by a scanner and never executed.
This is a feasibility check, not a benchmark. Results are in `docs/00-research.md`.

- Date: 2026-12-24, Semgrep 1.152.0
- Rules: `semgrep/semgrep-rules` at `bcee624f7732fd29d7fea9a3256a4aa9d3a9bbe3`, folder `ai/ai-best-practices`,
  files `mcp-command-injection.yaml` and `mcp-tool-poisoning.yaml` (not copied here because they have their own licence)

Download the two rule files into `rules/`, then run from this folder:

    semgrep scan --metrics=off --config rules samples

Expected: 3 alerts, on `p1_direct.py`, `p3_bare_decorator.py` and `q1_important.py`.
On Windows, set `PYTHONUTF8=1` first.
