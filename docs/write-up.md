# Building a scanner for MCP servers, and what it got wrong

An MCP server gives a language model tools: run this command, read that file. The model picks the arguments, and it can be
steered by any web page or email it reads. So every tool argument is untrusted input, even on a server that runs only on
your own laptop.

MCP Hunter reads the source code of such a server and asks two questions. Can a tool argument reach something dangerous
without an adequate check? Does the text that describes the tool try to manipulate the model?

## The check is the interesting part

Finding `open(path)` is easy. Knowing whether it is safe is not, because most real servers do have a check. It is often
nearly right:

- `path.startswith("/srv/notes")` accepts `/srv/notes-private`.
- Rejecting `..` does nothing against `/etc/passwd`.
- `re.match("[a-z]+", name)` checks only the beginning.

The engine therefore records what each check proves about each parameter, and an alert explains why the check falls short.

## Three mistakes worth telling

**1. My first score was wrong.** The script said that 12 of 12 patched versions were clean. It compared the exact source
line, so an alert that moved to the next function counted as fixed. The strict version says 10 of 12.

**2. A blind test hurt, and helped.** I found 12 of 12 known bugs in the code I developed on, then 4 of 7 in code I had set
aside unread. All three misses had one cause: I ignored a declared return type. Without the held-out set I would have
published the first number.

**3. A rule that hid bugs.** To reduce noise, I lowered the confidence of a check that applies only in some configurations.
I had treated a `bool` tool parameter as configuration, but the caller chooses it. The caller could simply pick the branch
with no check, and I had hidden the alert. A test written to attack my own rule caught it.

## What I would do next

- TypeScript: many MCP servers are written in it.
- More held-out cases, from more projects. Seven are too few.
- A precision figure that a second person has reviewed. My first triage says about one alert in three was a real bug.

I built this with an AI coding assistant. The design documents, tests and benchmark are in the repository so that each claim
can be checked.
