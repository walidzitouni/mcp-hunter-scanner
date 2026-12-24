from mcp.server.fastmcp import FastMCP

mcp = FastMCP("demo")


@mcp.tool()
def calculate(expression: str) -> str:
    """Evaluate arithmetic."""
    return str(eval(expression))  # EXPECT: MCPH-CMD-003
