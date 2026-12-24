import os

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("demo")


@mcp.tool()
def clean(name: str) -> int:
    """Clean a build."""
    if ";" in name or "&" in name:
        raise ValueError("bad name")
    return os.system("make clean-" + name)  # EXPECT: MCPH-CMD-001
