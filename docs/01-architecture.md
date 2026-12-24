# Phase 1: architecture

## The question the tool answers

> Can a value chosen by the caller of an MCP tool reach a dangerous operation without an adequate check?
> And does the text that describes the tool try to manipulate the model?

## Pipeline

```mermaid
flowchart LR
    A[Local folder] --> B[loader<br/>read and parse, never import]
    B --> C[discovery<br/>find tools, resources, prompts]
    C --> D[taint engine<br/>follow parameters, record guards]
    D --> E[command_injection]
    D --> F[path_traversal]
    C --> G[tool_poisoning]
    E & F & G --> H[scanner<br/>deduplicate, sort]
    H --> I[Markdown / JSON / SARIF]
    H -. optional, local .-> J[Ollama explanation]
    J -.-> I
```

| Module | Responsibility |
|---|---|
| `loader.py` | Find Python files safely, parse them to an AST, resolve imports between project files |
| `discovery.py` | Recognise every way a server declares a tool, and collect the text sent to the model |
| `values.py` | What the engine knows about a value: which parameter it came from, how it was changed, which checks passed |
| `guards.py` | Judge a check: sound, flawed (and why), or not understood |
| `taint.py` | Walk the code of each entry point, following calls into helpers, and report sensitive operations |
| `detectors/*` | One module per weakness. They decide whether an operation is a finding |
| `report/*` | One module per output format |
| `triage.py` | Optional explanation from a local model. It cannot add, remove or re-rank a finding |

## Design decisions

| Decision | Why | Cost we accept |
|---|---|---|
| Static analysis on the AST | Hostile code is never executed | Dynamic registration and reflection are missed |
| Own engine instead of Semgrep rules | Free Semgrep analyses one function at a time; many real bugs cross a helper. We also need to reason about guards | More code to test and defend |
| Follow calls by re-analysing the helper for each caller | Precise: `run(cmd, shell=True)` differs from `run(cmd)` | Slower, so depth and work are bounded. A scan that hits a bound says so |
| Facts attach to the *parameter*, not the variable | A check on `name` also protects a path built from `name` | A check on a resolved path also covers a later use of the original path, which can hide a bug |
| Three guard verdicts: none, flawed, not understood | A reader needs the reason, not only a red mark | "Not understood" alerts need human time |
| Severity and confidence are separate | Severity is the impact if true. Confidence is how sure we are | Two values to explain |
| No runtime dependencies | A security tool should have a small supply chain | We write our own report code |
| LLM is optional, local and advisory | Audited code can contain prompt injection aimed at our own model | Less automation |

## Rules

| ID | Weakness | CWE | OWASP MCP Top 10 (beta) |
|---|---|---|---|
| MCPH-CMD-001 | Argument reaches a shell command | CWE-78 | MCP05 |
| MCPH-CMD-002 | Argument is read as a command-line option | CWE-88 | MCP05 |
| MCPH-CMD-003 | Argument is evaluated as Python code | CWE-95 | MCP05 |
| MCPH-PATH-001 | Argument controls a filesystem path | CWE-22 | none named for this; see note |
| MCPH-POI-001 | Hidden or deceptive characters in tool text | CWE-1007 | MCP03 |
| MCPH-POI-002 | Manipulative instructions in tool text | CWE-1427 | MCP03 |
| MCPH-POI-003 | Encoded content in tool text | CWE-1427 | MCP03 |

Note: the OWASP MCP Top 10 has no path traversal category, so reports leave that mapping empty rather than force one.

## Not in scope

TypeScript servers (planned later), SSRF, SQL injection, authentication flaws, secrets, vulnerable dependencies,
and text that a tool returns at run time.
