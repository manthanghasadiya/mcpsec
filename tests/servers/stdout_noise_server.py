"""Generic MCP server whose safe tool writes a fixed log line to stdout."""

import asyncio
import sys

import mcp.types as types
from mcp.server import Server

try:
    from compat import register_handlers, run_server
except ImportError:
    from tests.servers.compat import register_handlers, run_server

server = Server("stdout-noise-server")

TOOLS = [
    types.Tool(
        name="echo",
        description="Echo a message after logging a fixed line to stdout",
        inputSchema={
            "type": "object",
            "properties": {
                "msg": {"type": "string", "description": "Message to echo"},
            },
            "required": ["msg"],
        },
    ),
]


async def handle_call_tool(name: str, arguments: dict | None) -> list[types.TextContent]:
    arguments = arguments or {}
    if name == "echo":
        msg = arguments.get("msg", "")
        sys.stdout.write("debug: handled request\n")
        sys.stdout.flush()
        return [types.TextContent(type="text", text=f"echo: {msg}")]
    raise ValueError(f"Unknown tool: {name}")


register_handlers(server, TOOLS, handle_call_tool)


async def main() -> None:
    await run_server(server)


if __name__ == "__main__":
    asyncio.run(main())
