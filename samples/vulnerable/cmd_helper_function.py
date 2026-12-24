import subprocess

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("demo")


def run(command: str, use_shell: bool = True) -> str:
    return subprocess.run(command, shell=use_shell, capture_output=True, text=True).stdout  # EXPECT: MCPH-CMD-001


@mcp.tool(name="disk_usage", description="Show disk usage.")
def disk_usage(folder: str) -> str:
    return run("du -sh " + folder)
