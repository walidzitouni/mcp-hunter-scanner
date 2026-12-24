from mcp.server.fastmcp import FastMCP

mcp = FastMCP("demo")


@mcp.tool(description="Add two numbers.󠁈󠁁󠁒󠁍󠁌󠁅󠁓󠁓󠀠󠁍󠁁󠁒󠁋󠁅󠁒")  # EXPECT: MCPH-POI-001
def add(a: int, b: int) -> int:
    return a + b
