# Phase 7: benchmark

## Method

- **Cases.** 14 published CVEs in 10 Python projects (command injection and path traversal), with 19 labelled dangerous
  lines. The case list and labels are derived from
  [mcpsafe's benchmark](https://github.com/thelostkid2002/mcpsafe) (Apache-2.0). I did not check every label by hand.
- **Split.** Cases were divided by a hash of their id before I read any of the code: 7 to develop on, 7 held out.
- **Found** means an alert of the right class, at the default confidence, within 3 lines of the label or with a data path
  that passes there.
- **Silent after the fix** means no such alert remains for the same weakness, tool and parameter in the patched version,
  even at another line. An earlier version of the script compared source lines, which was too generous: it gave 12 of 12
  on the development set where the strict rule gives 10.
- **Not fully unseen:** I had read about `mcp-server-git` CVEs during the research phase, before the split. I had not read its
  code.
- The detectors were frozen (git tag `detectors-frozen`) before the only blind run.

## MCP Hunter

| Run | Found | Silent after the fix | Result file |
|---|---|---|---|
| Held-out, blind | **4 of 7** | 4 of 4 found | `heldout-first-run.json` |
| Development set, current version | 12 of 12 | 10 of 12 | `dev.json` |
| Held-out, current version, **not blind** | 7 of 7 | 7 of 7 | `heldout-final-not-blind.json` |

**The three blind misses** are in one project and had one cause. The tool gets its client from a function that returns an
object stored by the framework, so the engine did not know its class. The function does declare its return type. Using that
hint fixed all three. One project counting three times is also why 4 of 7 is a
rough figure: by project it is 3 of 4.

**The two cases still flagged after their fix** are one real scanner mistake (it does not connect a check on the first word
with a later split of the same command) and one tool that passes free arguments to a program by design.

**Tool poisoning** gave no alert on any text in these projects. They are not known to be malicious, so this
measures false alarms only. A later scan of other servers gave one false alarm, now fixed. Detection has been measured
only on samples I wrote, so I make no claim about it.

**Own samples:** 26 of 26 expected alerts, none on 13 safe files. They are regression tests, not evidence.

## Comparison

Same files, scored the simple way for everyone: an alert within 3 lines of the label.

| Tool | Development (12) | Held-out (7) | Alerts, vulnerable versions | Alerts, fixed versions |
|---|---|---|---|---|
| MCP Hunter, current version | 12 | 7 (4 when blind) | 79 | 26 |
| Semgrep, official MCP rules | 0 | 0 | 2 | 2 |
| Semgrep, `p/python`, 37 rules for these weaknesses | 1 | 0 | 22 | 21 |
| Ant MCPScan, Semgrep stage only | 7 | 2 | 38,416 | 38,471 |

Read it with care:

- **It favours MCP Hunter.** It is the only tool here that was developed on part of these cases.
- MCPScan passes this first stage to a language model that filters it. I did not run that stage, so 38,416 is not what its
  user sees.
- The Semgrep engine used here (1.152.0, open source) follows data inside one function. The paid engine was not tested.
- Semgrep reports sinks of many kinds, so for MCPScan a hit near the label can be a coincidence.
- mcpsafe, the closest competitor, was not run. Doing so means installing and running it, and the cases come from its own benchmark.

## Precision

26 alerts remain on the fixed versions. This is a first triage made by the AI assistant from reading the code. **Nobody has
reviewed it independently**, so treat it as an estimate.

| Judgement | Alerts |
|---|---|
| Real: published later as other CVEs, and fixed in a later version | 9 |
| Probably what the tool is meant to do | 9 |
| Scanner mistake | 6 |
| Not settled | 2 |

So roughly one alert in three was a real bug and about one in four a scanner mistake. The same code can appear in two
snapshots and is then counted twice. While reading these alerts I fixed two causes of false alarms, which brought the number
down from 30 to 26.

## Argument injection (CWE-88)

No labelled case has this weakness, so the tables above say nothing about it. There is one piece of real evidence. In the
blind run, the scanner also reported `git_diff` and `git_checkout` in an old version of `mcp-server-git`. That is
[CVE-2025-68144](https://www.cve.org/CVERecord?id=CVE-2025-68144), and the alerts are gone in the later version that fixes
it. I knew of this CVE from the research phase and wrote a sample for it, so this is not a blind result.

## Does the explanation of the check help?

Not measured. The unit tests show that the verdicts (missing, flawed, conditional, not understood) are right on small
examples. I did not compare them with what the advisories say.

## Repeat it

The snapshots are public commits listed in `benchmark/cases.json`. Save each as `benchmark/work/tar/<commit>.tgz`, then:

```console
$ uv run python benchmark/run.py dev
$ uv run python benchmark/run.py heldout --name=my-run
$ uv run python benchmark/semgrep_pack.py <downloaded p/python file> pack.json
$ uv run python benchmark/compare.py official=<rules folder> mcpscan=<rule file> python-pack=pack.json
```

| Rules | Source |
|---|---|
| Official MCP rules | `semgrep/semgrep-rules`, `ai/ai-best-practices`, commit `bcee624f7732fd29d7fea9a3256a4aa9d3a9bbe3` |
| MCPScan | `antgroup/MCPScan`, `src/mcpscan/rules/semgrep-security-py.yml`, commit `6ef5941aeb46`, sha256 `720baad472db1c20…` |
| `p/python` | `https://semgrep.dev/c/p/python` on 2026-12-24, 37 of 151 rules kept, hash `c8ddf33c9a35c51c` |
