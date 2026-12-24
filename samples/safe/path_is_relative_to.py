from pathlib import Path

BASE = Path("/srv/notes").resolve()

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("demo")


@mcp.tool()
def read_note(name: str) -> str:
    """Read a note."""
    path = (BASE / name).resolve()
    if not path.is_relative_to(BASE):
        raise ValueError("outside the notes folder")
    return path.read_text()
