import asyncio
from mcp.server.fastmcp import FastMCP
mcp = FastMCP("x")
@mcp.tool()
async def a(host: str):
    return await asyncio.create_subprocess_shell("echo " + host)
