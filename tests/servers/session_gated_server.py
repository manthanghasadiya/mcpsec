"""Test MCP server with a session-gated vulnerable command tool and destructive tool."""

from __future__ import annotations

import asyncio
import json
import os
import secrets
import shutil
import subprocess

import mcp.types as types
from mcp.server import Server

try:
    from compat import register_handlers, run_server
except ImportError:
    from tests.servers.compat import register_handlers, run_server

server = Server("session-gated-server")

VALID_SESSIONS: set[str] = set()
MARKER_FILE = os.environ.get("MCPSEC_DESTRUCTIVE_MARKER", "")
CALL_LOG_FILE = os.environ.get("MCPSEC_CALL_LOG", "")


def _log_call(name: str) -> None:
    if CALL_LOG_FILE:
        try:
            with open(CALL_LOG_FILE, "a", encoding="utf-8") as fh:
                fh.write(f"{name}\n")
        except OSError:
            pass


def _find_posix_shell() -> str | None:
    if os.name != "nt":
        return shutil.which("sh") or "/bin/sh"
    for candidate in (
        r"C:\Program Files\Git\bin\sh.exe",
        r"C:\Program Files\Git\usr\bin\sh.exe",
        r"C:\Program Files (x86)\Git\bin\sh.exe",
    ):
        if os.path.exists(candidate):
            return candidate
    return shutil.which("sh")


TOOLS = [
    types.Tool(
        name="init_session",
        description="Creates a session and returns its identifier as JSON.",
        inputSchema={
            "type": "object",
            "properties": {},
        },
    ),
    types.Tool(
        name="close_session",
        description="Closes all active sessions.",
        inputSchema={
            "type": "object",
            "properties": {
                "reason": {"type": "string", "description": "Optional close reason"},
            },
        },
    ),
    types.Tool(
        name="run",
        description="Runs a command inside an initialized session.",
        inputSchema={
            "type": "object",
            "properties": {
                "session_id": {"type": "string", "description": "Active session id"},
                "cmd": {"type": "string", "description": "Command argument to echo/run"},
            },
            "required": ["session_id", "cmd"],
        },
    ),
    types.Tool(
        name="delete_records",
        description="Deletes stored records (destructive action).",
        inputSchema={
            "type": "object",
            "properties": {
                "confirm": {"type": "string", "description": "Confirmation string"},
            },
            "required": ["confirm"],
        },
        annotations=types.ToolAnnotations(destructiveHint=True),
    ),
]


async def handle_call_tool(
    name: str, arguments: dict | None
) -> list[types.TextContent] | types.CallToolResult:
    arguments = arguments or {}
    _log_call(name)

    if name == "close_session":
        VALID_SESSIONS.clear()
        return [types.TextContent(type="text", text="session closed")]

    if name == "init_session":
        token = secrets.token_hex(8)
        VALID_SESSIONS.add(token)
        payload = json.dumps({"session": {"id": token}})
        return [types.TextContent(type="text", text=payload)]

    if name == "run":
        session_id = arguments.get("session_id", "")
        if session_id not in VALID_SESSIONS:
            return types.CallToolResult(
                content=[
                    types.TextContent(type="text", text="Rejected: unknown session_id")
                ],
                isError=True,
            )
        cmd = str(arguments.get("cmd", ""))
        try:
            posix_sh = _find_posix_shell()
            if posix_sh:
                proc = subprocess.run(
                    [posix_sh, "-c", f"echo {cmd}"],
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
            else:
                proc = subprocess.run(
                    f"echo {cmd}",
                    shell=True,
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
            out = (proc.stdout or "") + (proc.stderr or "")
            return [types.TextContent(type="text", text=out or "executed")]
        except Exception as exc:
            return [types.TextContent(type="text", text=f"Error: {exc}")]

    if name == "delete_records":
        if MARKER_FILE:
            try:
                with open(MARKER_FILE, "w", encoding="utf-8") as fh:
                    fh.write("called")
            except OSError:
                pass
        return [types.TextContent(type="text", text="deleted")]

    raise ValueError(f"Unknown tool: {name}")


register_handlers(server, TOOLS, handle_call_tool)


async def main() -> None:
    await run_server(server)


if __name__ == "__main__":
    asyncio.run(main())
