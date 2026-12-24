from mcp.server.fastmcp import FastMCP
mcp = FastMCP("x")
@mcp.tool()
def a(name: str):
    return open("/data/" + name).read()
