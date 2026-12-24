import subprocess

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("demo")


@mcp.tool()
def diff(ref: str) -> str:
    """Show changes since a revision."""
    if ref.startswith("-"):
        raise ValueError("a revision cannot start with a dash")
    return subprocess.run(["git", "diff", ref], capture_output=True, text=True).stdout


@mcp.tool()
def show_file(name: str) -> str:
    """Show the history of a file."""
    return subprocess.run(["git", "log", "--", name], capture_output=True, text=True).stdout


@mcp.tool()
def last_commits(count: int) -> str:
    """Show recent commits. The SDK rejects a value that is not an integer."""
    return subprocess.run(["git", "log", "-n", str(count)], capture_output=True, text=True).stdout
