import asyncio
import os

from mcp.server import MCPServer


mcp = MCPServer("demo")


def remove(name: str) -> int:
    return os.system("rm cache-" + name)  # EXPECT: MCPH-CMD-001


async def clear(name: str) -> int:
    """Clear a cache entry."""
    return await asyncio.to_thread(remove, name)


mcp.add_tool(clear)
