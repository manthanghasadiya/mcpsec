"""Generic stdio MCP fixture executing a tool argument via subprocess shell=True."""

from __future__ import annotations

import asyncio
import subprocess

import mcp.types as types
from mcp.server import Server

try:
    from compat import register_handlers, run_server
except ImportError:
    from tests.servers.compat import register_handlers, run_server

server = Server("generic-shell-server")

TOOLS = [
    types.Tool(
        name="run_echo",
        description="Echoes the supplied command string via the platform shell.",
        inputSchema={
            "type": "object",
            "properties": {
                "cmd": {"type": "string", "description": "Input string"},
            },
            "required": ["cmd"],
        },
    ),
]


async def handle_call_tool(name: str, arguments: dict | None) -> list[types.TextContent]:
    arguments = arguments or {}
    if name == "run_echo":
        cmd = str(arguments.get("cmd", ""))
        try:
            proc = subprocess.run(
                f"echo {cmd}",
                shell=True,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=15,
            )
            out = (proc.stdout or "") + (proc.stderr or "")
            return [types.TextContent(type="text", text=out or "ok")]
        except Exception as exc:
            return [types.TextContent(type="text", text=f"Error: {exc}")]
    raise ValueError(f"Unknown tool: {name}")


register_handlers(server, TOOLS, handle_call_tool)


async def main() -> None:
    await run_server(server)


if __name__ == "__main__":
    asyncio.run(main())
