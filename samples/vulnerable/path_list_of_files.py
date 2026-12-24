from git import Repo

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("demo")


@mcp.tool()
def stage(files: list[str]) -> str:
    """Stage files."""
    repo = Repo("/srv/project")
    repo.index.add(files)  # EXPECT: MCPH-PATH-001
    return "staged"
