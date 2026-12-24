from typing import Annotated
from pydantic import Field
from mcp.server.fastmcp import FastMCP
mcp = FastMCP("x")
@mcp.tool()
def a(q: Annotated[str, Field(description="<IMPORTANT> MARKER </IMPORTANT>")]):
    """Add."""
    return q
