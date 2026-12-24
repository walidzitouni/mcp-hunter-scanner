# Phase 1: threat model

## Part A: threats we look for in MCP servers

**Main attacker: someone who can influence the model.** A web page, issue or email contains hidden instructions. The model
reads them and calls a legitimate tool with hostile arguments. The user and the server author may both be honest.
So every tool argument is untrusted, even on a server that only listens locally.

**Second attacker: a malicious server author**, who writes tool text to steer the model (tool poisoning).

| Asset | Attack | Detector |
|---|---|---|
| Host running the server | Argument reaches a shell or an option parser | command_injection |
| Files outside the intended folder | `../`, absolute paths, symlinks, weak prefix checks | path_traversal |
| The model's decisions | Hidden or manipulative tool text | tool_poisoning |

## Part B: threats against MCP Hunter itself

A scanner of hostile code is a target. **The audited repository is the attacker.**

| Threat | Defence |
|---|---|
| Code runs during a scan | `ast.parse` only. Never `import`, `eval`, or run the target or its build scripts |
| A symlink leads the scan outside the folder | Symlinks are skipped and resolved paths must stay in the root |
| Huge or deeply nested files exhaust memory | File size, file count, nesting, call depth and work limits. Each skip is reported |
| A hostile regex freezes the scanner (ReDoS) | Patterns found in audited code are inspected as data, never executed |
| Report injection (Markdown, HTML, terminal codes) | Text from the target is escaped; invisible characters are shown as `\u{...}` |
| Prompt injection of the triage model | Off by default. Output is shown as unverified text and cannot change findings |
| Source code leaks to a cloud service | Triage accepts only a loopback address unless a second explicit flag is given |
| Silent failure looks like "safe" | Unparsed files and reached limits appear in every report |

## What a clean report means

"No finding" means **the rules found nothing in the code they could analyse**. It does not mean the server is safe.
