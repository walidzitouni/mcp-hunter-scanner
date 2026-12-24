import asyncio

from fastmcp import FastMCP

mcp = FastMCP("demo")


@mcp.tool
async def lookup(domain: str) -> str:
    """Look up a domain."""
    process = await asyncio.create_subprocess_shell("nslookup {}".format(domain))  # EXPECT: MCPH-CMD-001
    return str(await process.wait())
