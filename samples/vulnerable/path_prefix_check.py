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
