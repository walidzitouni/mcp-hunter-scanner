import re

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("demo")


@mcp.tool()
def read_note(name: str) -> str:
    """Read a note."""
    if not re.match(r"^[\w./-]+$", name):
        raise ValueError("invalid name")
    return open("/srv/notes/" + name).read()  # EXPECT: MCPH-PATH-001
