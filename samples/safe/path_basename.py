from pathlib import Path

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("demo")


@mcp.tool()
def read_note(name: str) -> str:
    """Read a note."""
    return (Path("/srv/notes") / Path(name).name).read_text()
