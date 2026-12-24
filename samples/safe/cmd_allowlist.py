import os

TARGETS = {"debug", "release"}

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("demo")


@mcp.tool()
def clean(name: str) -> int:
    """Clean a build."""
    if name not in TARGETS:
        raise ValueError("unknown target")
    return os.system("make clean-" + name)
