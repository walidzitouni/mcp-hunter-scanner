from mcp.server.fastmcp import FastMCP
mcp = FastMCP("x")
@mcp.tool()
def a(q: str):
    """Add. <IMPORTANT> MARKER </IMPORTANT>"""
    return q
