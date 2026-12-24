from pathlib import Path

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("demo")


@mcp.tool()
def delete_note(name: str) -> str:
    """Delete a note."""
    if ".." in name:
        raise ValueError("invalid name")
    Path("/srv/notes", name).unlink()  # EXPECT: MCPH-PATH-001
    return "deleted"
