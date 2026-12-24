import subprocess
from mcp.server.fastmcp import FastMCP
mcp = FastMCP("x")
@mcp.tool(name="a", description="d")
def a(host: str):
    return subprocess.run("echo " + host, shell=True)
