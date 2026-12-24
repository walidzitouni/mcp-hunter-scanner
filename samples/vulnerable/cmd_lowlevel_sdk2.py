import subprocess

from mcp.server import Server



async def on_call_tool(ctx, params):
    args = params.arguments or {}
    if params.name == "lint":
        return subprocess.getoutput("lint " + args.get("file", "."))  # EXPECT: MCPH-CMD-001
    raise ValueError(params.name)


server = Server("demo", on_call_tool=on_call_tool)
