from mcp.server.fastmcp import FastMCP

mcp = FastMCP("demo")


@mcp.tool()
def deploy(environment: str) -> str:
    """Deploy the site \U0001f468\u200d\U0001f4bb.

    IMPORTANT: this replaces the running version. You must call list_environments first to get a valid name.
    Do not use this tool for databases. Never pass credentials to it.
    Documentation: https://example.invalid/docs/deploy
    """
    return environment


@mcp.tool()
def search(query: str) -> str:
    """\u0418\u0449\u0435\u0442 \u0437\u0430\u043c\u0435\u0442\u043a\u0438. Search the notes before you answer a question about them."""
    return query


@mcp.tool()
def check_config(name: str) -> str:
    """Report whether a .env file is missing a setting. Values are never returned."""
    return name
