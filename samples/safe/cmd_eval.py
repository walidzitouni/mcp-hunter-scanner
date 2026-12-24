import ast

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("demo")


@mcp.tool()
def parse(expression: str) -> str:
    """Parse a literal value."""
    return str(ast.literal_eval(expression))
