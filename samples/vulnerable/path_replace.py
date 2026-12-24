from mcp.server.fastmcp import FastMCP

mcp = FastMCP("demo")


@mcp.tool()
def read_note(name: str) -> str:
    """Read a note."""
    cleaned = name.replace("../", "")
    return open("/srv/notes/" + cleaned).read()  # EXPECT: MCPH-PATH-001
