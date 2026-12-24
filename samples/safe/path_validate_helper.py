import os

BASE = os.path.realpath("/srv/notes")

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("demo")


def safe_path(name: str) -> str:
    path = os.path.realpath(os.path.join(BASE, name))
    if os.path.commonpath([BASE, path]) != BASE:
        raise ValueError("outside the notes folder")
    return path


@mcp.tool()
def write_note(name: str, text: str) -> str:
    """Write a note."""
    with open(safe_path(name), "w") as handle:
        handle.write(text)
    return "ok"
