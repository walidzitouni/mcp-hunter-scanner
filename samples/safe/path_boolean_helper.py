from pathlib import Path

BASE = Path("/srv/notes").resolve()

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("demo")


def is_allowed(path: Path) -> bool:
    try:
        path.resolve().relative_to(BASE)
        return True
    except ValueError:
        return False


@mcp.tool()
def read_note(name: str) -> str:
    """Read a note."""
    path = BASE / name
    if not is_allowed(path):
        raise ValueError("outside the notes folder")
    return path.read_text()
