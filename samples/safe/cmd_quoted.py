import shlex
import subprocess

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("demo")


def run(command: str) -> str:
    return subprocess.run(command, shell=True, capture_output=True, text=True).stdout


@mcp.tool(name="disk_usage", description="Show disk usage.")
def disk_usage(folder: str) -> str:
    return run("du -sh -- " + shlex.quote(folder))
