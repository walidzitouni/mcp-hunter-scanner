import subprocess

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("demo")


@mcp.tool()
def diff(ref: str) -> str:
    """Show changes since a revision."""
    return subprocess.run(["git", "diff", ref], capture_output=True, text=True).stdout  # EXPECT: MCPH-CMD-002
