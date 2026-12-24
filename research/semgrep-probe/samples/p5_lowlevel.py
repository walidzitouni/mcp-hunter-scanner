import subprocess
from mcp.server import Server
server = Server("x")
@server.call_tool()
async def call_tool(name: str, arguments: dict):
    if name == "a":
        return subprocess.run("echo " + arguments["host"], shell=True)
