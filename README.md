# MCP Hunter

A static security auditor for Python [MCP](https://modelcontextprotocol.io) servers. It follows each tool parameter
through the code and reports when it reaches a shell, an option parser, `eval` or a file path without an adequate check.
It also inspects the text a server sends to the model for hidden or manipulative instructions.

**The audited code is never imported, installed or run.** No runtime dependencies.

```console
$ mcp-hunter scan samples/vulnerable/path_prefix_check.py
```

See the [demo](docs/demo.md) for real output.

## Why another scanner

Several exist, and some already trace data flow (see the [research](docs/00-research.md)). This one focuses on two points:

- **It judges the check, not only the flow.** Each alert says whether the check is missing, flawed (and why), or not
  understood. For example, `path.startswith("/srv/notes")` also accepts `/srv/notes-private`.
- **It covers argument injection (CWE-88).** `["git", "diff", ref]` has no shell, but a `ref` of `--output=file` is still
  an option.

Both ideas rest on tests and a few real examples. The benchmark does not prove that they beat other tools.

## Results

Measured on real servers, before and after the fix of 14 published CVEs (19 labelled code locations).

| | Development set (12) | Held-out set (7) |
|---|---|---|
| Found, first blind run | not applicable | **4 of 7** |
| Found, current version | 12 of 12 | 7 of 7, *no longer blind* |
| Silent after the fix, current version | 10 of 12 | 7 of 7 |

**4 of 7 is the number to trust.** The other results come after I had seen the code. Method, comparison with Semgrep and
limits are in the [benchmark](docs/03-benchmark.md).

## How it works

```mermaid
flowchart LR
    A[Local folder] --> B[loader<br/>parse, never import]
    B --> C[discovery<br/>tools, resources, prompts]
    C --> D[taint engine<br/>follow parameters, record checks]
    D --> E[command injection]
    D --> F[path traversal]
    C --> G[tool poisoning]
    E & F & G --> H[scanner<br/>merge and sort]
    H --> I[Markdown / JSON / SARIF]
    H -. optional, local .-> J[Ollama note]
    J -.-> I
```

## Use

Needs Python 3.12 and [uv](https://docs.astral.sh/uv/).

```console
$ uv sync
$ uv run mcp-hunter scan path/to/server                      # Markdown on screen
$ uv run mcp-hunter scan path/to/server -f sarif -o out.sarif  # for code scanning
$ uv run mcp-hunter scan path/to/server --min-confidence low   # show uncertain alerts too
$ uv run mcp-hunter scan path/to/server --triage llama3.1      # notes from a local Ollama model
```

Exit codes: `0` no alert, `1` at least one alert (`--fail-on` sets the severity), `2` the scan could not run.

| Rule | Weakness | CWE |
|---|---|---|
| MCPH-CMD-001 | Argument reaches a shell command, or chooses the program | CWE-78 |
| MCPH-CMD-002 | Argument can be read as a command-line option | CWE-88 |
| MCPH-CMD-003 | Argument is evaluated as Python code | CWE-95 |
| MCPH-PATH-001 | Argument controls a filesystem path | CWE-22 |
| MCPH-POI-001 | Hidden or look-alike characters in tool text | CWE-1007 |
| MCPH-POI-002 | Manipulative instructions in tool text | CWE-1427 |
| MCPH-POI-003 | Encoded content in tool text | CWE-1427 |

## Limits

- Python only. TypeScript files are counted in the report but not analysed.
- Servers that build their tools with their own framework may not be recognised. The report says when nothing was found
  to check.
- An alert is a lead, not a vulnerability. Many file tools are meant to open any path their user names.
- No alert does not mean safe.

## Responsible use

Scan local copies only. If an alert proves real, follow the [disclosure steps](docs/04-disclosure.md) and publish nothing
until it is fixed.

## Documents

[Research](docs/00-research.md) · [Architecture](docs/01-architecture.md) · [Threat model](docs/02-threat-model.md) ·
[Benchmark](docs/03-benchmark.md) · [Disclosure](docs/04-disclosure.md) · [Write-up](docs/write-up.md) ·
[Study guide](docs/study-guide.md)

## License

[Apache-2.0](LICENSE), copyright 2026 Walid Zitouni. Third-party material is listed in [NOTICE](NOTICE).
