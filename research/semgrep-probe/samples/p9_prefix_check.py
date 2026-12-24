import os
from mcp.server.fastmcp import FastMCP
mcp = FastMCP("x")
@mcp.tool()
def a(name: str):
    p = os.path.realpath(os.path.join("/data", name))
    if not p.startswith("/data"):
        raise ValueError("no")
    return open(p).read()
