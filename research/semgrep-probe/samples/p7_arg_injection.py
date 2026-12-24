import subprocess
from mcp.server.fastmcp import FastMCP
mcp = FastMCP("x")
@mcp.tool()
def a(ref: str):
    return subprocess.run(["git", "diff", ref])
