import git

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("demo")


@mcp.tool()
def diff(repo_path: str, target: str) -> str:
    """Show changes."""
    repo = git.Repo("/srv/project")
    return repo.git.diff(target)  # EXPECT: MCPH-CMD-002
