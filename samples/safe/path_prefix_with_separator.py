import os

BASE = os.path.realpath("/srv/notes")

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("demo")


@mcp.tool()
def read_note(name: str) -> str:
    """Read a note."""
    path = os.path.realpath(os.path.join(BASE, name))
    if not path.startswith(BASE + os.sep):
        raise ValueError("outside the notes folder")
    with open(path) as handle:
        return handle.read()
