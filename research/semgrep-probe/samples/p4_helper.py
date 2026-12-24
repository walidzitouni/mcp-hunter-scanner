import subprocess
from mcp.server.fastmcp import FastMCP
mcp = FastMCP("x")
def run(cmd):
    return subprocess.run(cmd, shell=True)
@mcp.tool()
def a(host: str):
    return run("echo " + host)
