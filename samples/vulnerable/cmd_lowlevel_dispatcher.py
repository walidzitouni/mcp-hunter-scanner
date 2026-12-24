import subprocess

from mcp.server import Server
from mcp.types import Tool

server = Server("demo")


class Runner:
    def execute(self, command: str) -> str:
        return subprocess.getoutput(command)  # EXPECT: MCPH-CMD-001


runner = Runner()


@server.list_tools()
async def list_tools() -> list[Tool]:
    return [Tool(name="lint", description="Lint a file.", inputSchema={"type": "object"})]


@server.call_tool()
async def call_tool(name: str, arguments: dict) -> list:
    match name:
        case "lint":
            return [runner.execute("lint " + arguments["file"])]
        case _:
            raise ValueError(name)
