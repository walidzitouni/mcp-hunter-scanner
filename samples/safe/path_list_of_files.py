from pathlib import Path

from git import Repo

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("demo")


@mcp.tool()
def stage(files: list[str]) -> str:
    """Stage files."""
    root = Path("/srv/project").resolve()
    for name in files:
        if not (root / name).resolve().is_relative_to(root):
            raise ValueError("outside the repository")
    repo = Repo(root)
    repo.index.add(files)
    return "staged"
