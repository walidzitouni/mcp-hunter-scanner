import os

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("demo")


@mcp.tool()
def read_note(name: str) -> str:
    """Read a note."""
    with open(os.path.join("/srv/notes", name)) as handle:  # EXPECT: MCPH-PATH-001
        return handle.read()
