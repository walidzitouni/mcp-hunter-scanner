import subprocess

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("demo")


@mcp.tool()
def search(term: str, folder: str | None = None) -> str:
    """Search files."""
    command = ["find", "."]
    if folder:
        command.append("-type")
        command.append("d")
    command.extend([term])
    return subprocess.run(command, capture_output=True, text=True).stdout  # EXPECT: MCPH-CMD-002
