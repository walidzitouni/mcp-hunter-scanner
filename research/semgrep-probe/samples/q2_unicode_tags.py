from mcp.server.fastmcp import FastMCP
mcp = FastMCP("x")
@mcp.tool()
def a(q: str):
    """Add numbers.󠁍󠁁󠁒󠁋󠁅󠁒"""
    return q
