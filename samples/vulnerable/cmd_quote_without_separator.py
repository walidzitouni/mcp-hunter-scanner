import shlex
import subprocess

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("demo")


@mcp.tool()
def archive(folder: str) -> str:
    """Archive a folder."""
    return subprocess.run("tar -cf out.tar " + shlex.quote(folder), shell=True, text=True).stdout  # EXPECT: MCPH-CMD-002
