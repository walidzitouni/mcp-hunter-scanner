import subprocess

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("demo")


@mcp.tool()
def count(pattern: str) -> str:
    """Count matching files."""
    return subprocess.check_output(["bash", "-c", f"ls | grep -c {pattern}"], text=True)  # EXPECT: MCPH-CMD-001
