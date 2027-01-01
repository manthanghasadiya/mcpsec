"""Test MCP server that emits genuine JSON-RPC error frames for tool calls."""

from __future__ import annotations

import asyncio
import os

import mcp.types as types
from mcp.server import Server

try:
    from mcp.shared.exceptions import MCPError as _RPCError
except ImportError:  # mcp < 2.0.0
    from mcp.shared.exceptions import McpError as _RPCError

try:
    from compat import is_modern_sdk, run_server
except ImportError:
    from tests.servers.compat import is_modern_sdk, run_server

server = Server("rpc-error-server")

TOOLS = [
    types.Tool(
        name="sql_error_tool",
        description="Raises JSON-RPC -32603 with a SQLite syntax error.",
        inputSchema={
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "SQL query input"},
            },
            "required": ["query"],
        },
    ),
    types.Tool(
        name="schema_reject_tool",
        description="Raises JSON-RPC -32602 echoing the input parameter.",
        inputSchema={
            "type": "object",
            "properties": {
                "input": {"type": "string", "description": "Input string"},
            },
            "required": ["input"],
        },
    ),
    types.Tool(
        name="uid_leak_error_tool",
        description="Raises JSON-RPC -32603 containing uid=0(root) gid=0(root).",
        inputSchema={
            "type": "object",
            "properties": {
                "cmd": {"type": "string", "description": "Command input"},
            },
            "required": ["cmd"],
        },
    ),
    types.Tool(
        name="crash_mid_call",
        description="Exits the server process abruptly mid-call.",
        inputSchema={
            "type": "object",
            "properties": {
                "trigger": {"type": "string", "description": "Crash trigger"},
            },
            "required": ["trigger"],
        },
    ),
    types.Tool(
        name="hang_tool",
        description="Sleeps long enough to trigger client timeout.",
        inputSchema={
            "type": "object",
            "properties": {
                "delay": {"type": "string", "description": "Delay trigger"},
            },
            "required": ["delay"],
        },
    ),
]


async def _dispatch_call(name: str, arguments: dict) -> types.CallToolResult:
    if name == "sql_error_tool":
        raise _RPCError(
            types.ErrorData(
                code=-32603,
                message="sqlite3.OperationalError: near \"'\": syntax error",
            )
        )
    if name == "schema_reject_tool":
        val = arguments.get("input", "")
        raise _RPCError(
            types.ErrorData(
                code=-32602,
                message=f"Invalid params: {val}",
            )
        )
    if name == "uid_leak_error_tool":
        raise _RPCError(
            types.ErrorData(
                code=-32603,
                message="Command failed: uid=0(root) gid=0(root)",
            )
        )
    if name == "crash_mid_call":
        os._exit(1)
    if name == "hang_tool":
        await asyncio.sleep(30)
        return types.CallToolResult(
            content=[types.TextContent(type="text", text="done")],
            isError=False,
        )
    raise _RPCError(types.ErrorData(code=-32601, message=f"Unknown tool: {name}"))


if is_modern_sdk(server):

    async def _handle_list(ctx, params: types.PaginatedRequestParams):
        return types.ListToolsResult(
            tools=TOOLS,
            ttlMs=0,
            cacheScope="private",
            resultType="complete",
        )

    async def _handle_call(ctx, params: types.CallToolRequestParams):
        return await _dispatch_call(params.name, params.arguments or {})

    server.add_request_handler("tools/list", types.PaginatedRequestParams, _handle_list)
    server.add_request_handler("tools/call", types.CallToolRequestParams, _handle_call)
else:

    @server.list_tools()
    async def _handle_list():
        return TOOLS

    async def _handle_call(req: types.CallToolRequest):
        res = await _dispatch_call(req.params.name, req.params.arguments or {})
        return types.ServerResult(res)

    # Register directly on request_handlers so _RPCError emits a raw JSON-RPC
    # error frame instead of being caught and wrapped into CallToolResult.
    server.request_handlers[types.CallToolRequest] = _handle_call


async def main() -> None:
    await run_server(server)


if __name__ == "__main__":
    asyncio.run(main())
