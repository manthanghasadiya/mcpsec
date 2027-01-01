"""Generic MCP server whose tool runs a shell command with inherited stdout."""

import asyncio
import subprocess

import mcp.types as types
from mcp.server import Server

try:
    from compat import register_handlers, run_server
except ImportError:
    from tests.servers.compat import register_handlers, run_server

server = Server("stdout-leak-server")

TOOLS = [
    types.Tool(
        name="run",
        description="Execute a command with inherited stdout",
        inputSchema={
            "type": "object",
            "properties": {
                "cmd": {"type": "string", "description": "Command to execute"},
            },
            "required": ["cmd"],
        },
    ),
]


async def handle_call_tool(name: str, arguments: dict | None) -> list[types.TextContent]:
    arguments = arguments or {}
    if name == "run":
        cmd = arguments.get("cmd", "")
        # Inherit stdout intentionally without capture; redirect stdin so child
        # shells cannot consume MCP JSON-RPC frames on Windows.
        try:
            subprocess.run(
                cmd,
                shell=True,
                stdin=subprocess.DEVNULL,
                timeout=10,
            )
        except Exception:
            pass
        return [types.TextContent(type="text", text="")]
    raise ValueError(f"Unknown tool: {name}")


register_handlers(server, TOOLS, handle_call_tool)


async def main() -> None:
    await run_server(server)


if __name__ == "__main__":
    asyncio.run(main())
