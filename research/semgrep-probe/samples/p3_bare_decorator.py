import subprocess
from fastmcp import FastMCP
mcp = FastMCP("x")
@mcp.tool
def a(host: str):
    return subprocess.run("echo " + host, shell=True)
