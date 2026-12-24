# Demo

Real output of the current version on our own harmless samples.

## A folder check that is nearly right

```python
import os

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("demo")


@mcp.tool()
def read_note(name: str) -> str:
    """Read a note."""
    path = os.path.realpath(os.path.join("/srv/notes", name))
    if not path.startswith("/srv/notes"):
        raise ValueError("outside the notes folder")
    with open(path) as handle:  # EXPECT: MCPH-PATH-001
        return handle.read()
```

```console
$ mcp-hunter scan samples/vulnerable/path_prefix_check.py
```

### MCP Hunter report: vulnerable

**1 alert** in 1 Python files, 1 entry points and 2 pieces of tool text.

An alert is a lead to verify by hand, not a confirmed vulnerability.

#### Alerts

##### 1. Tool argument controls a filesystem path

- **Where:** `path_prefix_check.py:14`
- **Severity:** high, **confidence:** high
- **Rule:** MCPH-PATH-001 (CWE-22)
- **What:** 'name' from tool 'read\_note' decides which path is read.
- **Check in the code:** flawed (a plain prefix comparison also accepts sibling folders, for example '/srv/notes-private' for '/srv/notes')
- **Code or text:** `with open(path) as handle:  # EXPECT: MCPH-PATH-001`
- **Fix:** Resolve the full path with Path.resolve(), then require is_relative_to(base) before using it.

Data path:

1. `path_prefix_check.py:9` tool 'read\_note' receives 'name'
2. `path_prefix_check.py:11` stored in 'path'
3. `path_prefix_check.py:14` decides which path is read

## The safe version

```console
$ mcp-hunter scan samples/safe/path_prefix_with_separator.py
```

### MCP Hunter report: safe

**0 alerts** in 1 Python files, 1 entry points and 2 pieces of tool text.

An alert is a lead to verify by hand, not a confirmed vulnerability.

No alert at this confidence. This does not prove that the server is safe.

## Text that a reviewer cannot see

The description of this tool looks like "Add two numbers."

```console
$ mcp-hunter scan samples/vulnerable/poison_unicode_tags.py
```

### MCP Hunter report: vulnerable

**1 alert** in 1 Python files, 1 entry points and 2 pieces of tool text.

An alert is a lead to verify by hand, not a confirmed vulnerability.

#### Alerts

##### 1. Hidden or deceptive characters in tool text

- **Where:** `poison_unicode_tags.py:6`
- **Severity:** high, **confidence:** high
- **Rule:** MCPH-POI-001 (CWE-1007, MCP03:2025 Tool Poisoning)
- **What:** The description of 'add' contains 15 hidden characters (U+E0020, U+E0041, U+E0045, U+E0048, U+E004B and 4 more), which spell: 'HARMLESS MARKER'.
- **Code or text:** `Add two numbers.\u{e0048}\u{e0041}\u{e0052}\u{e004d}\u{e004c}\u{e0045}\u{e0053}\u{e0053}\u{e0020}\u{e004d}\u{e0041}\u{e0052}\u{e004b}\u{e0045}\u{e0052}`
- **Fix:** Remove invisible, direction-changing and look-alike characters from text sent to the model.
