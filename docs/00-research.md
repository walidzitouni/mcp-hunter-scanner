# Phase 0: what already exists, and what MCP Hunter can add

Research date: 2026-12-24. This field changes weekly, so re-check before quoting anything publicly.

**Evidence labels**

- **[P]** I read it in the primary source (repository, CVE record, paper).
- **[S]** Self-reported by a tool's author. Not independently checked.
- **[T]** I tested it locally.

## 1. Conclusion

The idea is **not new**. Several tools already trace MCP tool arguments to dangerous calls, and one of
them (mcpsafe) is close to our design. "First MCP scanner" would be a false claim.

There is still a real problem to work on: **existing scanners are unreliable.** An independent study of
8 scanners found average precision of 45.53%, and only 24.17% of known vulnerable cases detected, on a small
ground truth of 10 CVEs [P: [MCPZoo](https://arxiv.org/abs/2607.11086)].

So the proposed goal is a **narrow Python scanner that explains its evidence**, with an honest benchmark.

## 2. Existing tools

| Tool | How it works | Strength | Limit that matters to us |
|---|---|---|---|
| [Snyk Agent Scan](https://github.com/snyk/agent-scan) (formerly Invariant `mcp-scan`) | Discovers installed servers, reads tool descriptions, analyses them through Snyk's API [P] | Broad discovery, poisoning and toxic flows | Starts local servers to read their tools, needs a token, sends tool descriptions to an API [P]. Conflicts with our rule of never running audited code |
| [Cisco MCP Scanner](https://github.com/cisco-ai-defense/mcp-scanner) | YARA rules, LLM, and source analysis with cross-file data flow [P] | Most complete; 10 languages; its YARA rules cover Unicode tag characters and zero-width word splitting [P] | The source analyser requires an LLM, which gives the verdict [P] (a local endpoint is supported) |
| [Ant Group MCPScan](https://github.com/antgroup/MCPScan) | Semgrep taint rules, then optional LLM stages [P] | Reads source without running it | LLM stages use DeepSeek by default [P] |
| [Semgrep MCP rules](https://github.com/semgrep/semgrep-rules/tree/develop/ai/ai-best-practices) | Official open rules [P] | Easy to run, trusted engine | Narrow patterns, no MCP path traversal rule in the repository [P]. See section 3 |
| [mcpsafe](https://github.com/thelostkid2002/mcpsafe) | Static taint for Python and TypeScript, SARIF, offline [P] | **Closest competitor.** Reports 104/112 vulnerable sinks found in real CVE commits, 14 of them only as informational [S] | Pre-MVP. Also reports 27 sinks still flagged after the fix [S]. No poisoning or argument injection rule yet; both are listed as future work [P] |
| [MCPThreat-Scan](https://github.com/0xtahaa/MCPThreat-Scan) | Semgrep rules, optional OpenAI review [P] | Covers injection and poisoning, SARIF, version diff | Path traversal is not in its category list [P]. Its author says the benchmark was written together with the rules [P] |

There are many smaller scanners too. **A CLI, SARIF output, OWASP mapping and offline mode are now basic
expectations, not selling points.**

### Research prototypes

- **[MCP-BiFlow](https://arxiv.org/abs/2605.07836)**: finds 30 of 32 confirmed cases; default CodeQL finds 1.
  Manual review confirmed 118 vulnerable paths in 87 servers. Description poisoning is out of scope, and the authors
  call false positives their main challenge [P].
- **[VIPER-MCP](https://arxiv.org/abs/2605.21392)**: CodeQL plus automated exploitation. Reports 106 zero-days and
  67 CVE IDs [P]. It runs servers and generates exploits, which our safety rules exclude.
- **[Cross-framework poisoning study](https://arxiv.org/abs/2611.03555)**: a regex description scanner stops 20 of 45
  attack scenarios with 7.2% false positives on 125 benign descriptions. The class it calls "Unicode encoding"
  succeeded in 0 of 209 cells [P].
- **[MCPTox](https://arxiv.org/abs/2508.14925)**: 1,348 poisoning test cases built from 45 real servers [P].
  It measures how agents behave, not how well scanners detect.

The Unicode result is a warning for phase 5: hidden characters in a description are strong evidence of *intent*, but that does
not prove the attack works. The paper may not have tested every kind of invisible character, including the tag characters
in our probe, so we should report them without exaggerating their impact.

## 3. Small local test of Semgrep's MCP rules [T]

I wrote 14 tiny files with harmless markers and ran Semgrep 1.152.0 with the two official rules
(`mcp-command-injection-python`, `mcp-tool-poisoning-generic`). The files are in
[`research/semgrep-probe`](../research/semgrep-probe). **This is a feasibility check, not a benchmark:** I chose
the cases after reading the rules.

| Probe | Alert? |
|---|---|
| `@mcp.tool()` with `shell=True` | Yes |
| `@mcp.tool` without parentheses | Yes |
| `@mcp.tool(name=..., description=...)` | **No** |
| Command built in the tool, executed in a helper function | **No** |
| Low-level `@server.call_tool()` dispatcher | **No** |
| `asyncio.create_subprocess_shell` | **No** |
| Argument injection: `["git", "diff", ref]` | **No** |
| Path traversal (2 files) | No rule exists |
| `<IMPORTANT>` in a `"""` docstring | Yes |
| Same text in a `'''` docstring | **No** |
| Same text in a parameter's `Field(description=...)` | **No** |
| Invisible Unicode tag characters | **No** |
| Paraphrased manipulation | **No** |

The helper-function miss fits the free engine's limit of analysing one function at a time. The paid engine was not tested.

What we learn: finding every way a tool can be *declared* matters as much as finding dangerous calls.

## 4. CVEs that define our detectors

All checked against official CVE records [P]. Python projects are preferred because we start with Python.

| CVE | Project | Weakness | What it teaches us |
|---|---|---|---|
| [CVE-2025-5277](https://www.cve.org/CVERecord?id=CVE-2025-5277) | aws-mcp-server (Python) | CWE-78 | Command injection |
| [CVE-2025-59377](https://www.cve.org/CVERecord?id=CVE-2025-59377) | mcp-kubernetes-server (Python) | CWE-78 | `shell=True` defeats a "read-only" mode |
| [CVE-2025-68144](https://www.cve.org/CVERecord?id=CVE-2025-68144) | mcp-server-git (Python) | CWE-88 | **No shell needed**: `--output=...` is read as an option |
| [CVE-2026-85626](https://www.cve.org/CVERecord?id=CVE-2026-85626) | git-mcp-server (TypeScript) | CWE-88 | Same mistake in another project |
| [CVE-2025-68145](https://www.cve.org/CVERecord?id=CVE-2025-68145) | mcp-server-git (Python) | CWE-22 | A configured limit was never enforced |
| [CVE-2026-27735](https://www.cve.org/CVERecord?id=CVE-2026-27735) | mcp-server-git (Python) | CWE-22 | The sink is a library call, not `open()` |
| [CVE-2026-27825](https://www.cve.org/CVERecord?id=CVE-2026-27825) | mcp-atlassian (Python) | CWE-22, CWE-73 | Arbitrary write can become code execution |
| [CVE-2026-155816](https://www.cve.org/CVERecord?id=CVE-2026-155816) | cli-mcp-server (Python) | CWE-22 | **Flawed check**: `/app2` starts with `/app` |
| [CVE-2025-53110](https://www.cve.org/CVERecord?id=CVE-2025-53110) | Filesystem server (TypeScript) | CWE-22 | Same prefix mistake |
| [CVE-2025-53109](https://www.cve.org/CVERecord?id=CVE-2025-53109) | Filesystem server (TypeScript) | CWE-59 | Symlinks escape an allowed directory |

Known but out of scope: [CVE-2025-6514](https://www.cve.org/CVERecord?id=CVE-2025-6514) (a client, attacked by a server)
and [CVE-2025-49596](https://www.cve.org/CVERecord?id=CVE-2025-49596) (missing authentication in MCP Inspector).

**Why we check primary records:** one search summary linked CVE-2026-0755 to the Figma server. The official record
says [gemini-mcp-tool](https://www.cve.org/CVERecord?id=CVE-2026-0755).

## 5. What MCP Hunter can do differently

These are **hypotheses to test in phase 7**, not established advantages.

> **Result (phase 7):** 1 has one real example but no labelled case. 2 was not measured. 3 works on our own samples and gave
> almost no false alarms; detection on real malicious servers is unknown. 4 and 5 were done. See
> [the benchmark](03-benchmark.md).

1. **Argument injection (CWE-88) as a first-class check.** Real CVEs exist, the Semgrep rule did not alert on our probe, and
   mcpsafe lists it as a to-do. Common advice ("use a list, not `shell=True`") does not fix it.
2. **Explain the guard, not only the path.** Each alert says: no check found, flawed check (and why), or a check we
   could not understand. mcpsafe also reports detecting the flawed prefix check in CVE-2025-53110 [S]. I did not read how it
   separates flawed checks from sound ones, so whether our explanation adds anything must be tested.
3. **Poisoning checks on source, including schemas.** Read names, descriptions and parameter fields from the code,
   without starting the server or needing an LLM.
4. **Measure the fixed version too.** Test each CVE before and after its patch. A scanner that still alerts after a
   correct fix has not understood the bug.
5. **Publish failures.** Held-out cases, missed cases and false positives go in the report.

### What we should not claim

- That we are first, or better than mcpsafe, before measuring it.
- That invisible-Unicode detection, local LLM support, SARIF or offline mode are unique.
- That static analysis proves exploitability. It produces candidates that a human confirms.

## 6. Consequences for later phases

- **Declaration styles (phase 1).** The official SDK is now `mcp` 2.4.1 and uses `MCPServer`; older code uses `FastMCP`.
  We need both, plus the separate `fastmcp` package and the low-level `@server.call_tool()`.
- **Benchmark opponents (phase 7).** Semgrep, mcpsafe and MCPScan's static stage fit our rules. Snyk does not, because
  it starts servers. Cisco's source analyser would need a local model.
- **OWASP mapping.** [OWASP MCP Top 10](https://owasp.org/www-project-mcp-top-10/) is still in beta [P]. MCP05 covers
  command injection and MCP03 covers tool poisoning. **No category is named for path traversal**, so we will use
  CWE-22 and state that honestly instead of forcing a match.
- **Known limits.** Static analysis will miss dynamic registration, reflection and some library behaviour.

## 7. Not verified

- I did not run mcpsafe, MCPThreat-Scan, MCPScan, Cisco or Snyk. Their rows come from their own code and documentation.
- I read abstracts and selected sections of the papers, not every page.
- I did not check whether every CVE above has a clean "before" and "after" commit. That is needed for phase 7.
- Some CVEs are only days old, including CVE-2026-155816 (published 2026-12-21). Check for a fix before using that
  project publicly.
