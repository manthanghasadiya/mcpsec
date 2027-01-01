"""
MCP client — connects to MCP servers via stdio or HTTP, enumerates tools/resources/prompts.
"""

from __future__ import annotations

import asyncio
import json
import os
import shlex
import shutil
import sys
import tempfile
import time
from contextlib import AsyncExitStack
from dataclasses import dataclass, field
from types import SimpleNamespace
from typing import Any

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from pydantic import ValidationError

try:
    from mcp.client.streamable_http import streamable_http_client
except ImportError:  # mcp < 2.0.0
    from mcp.client.streamable_http import streamablehttp_client as streamable_http_client

try:
    from mcp.shared.exceptions import MCPError as _RPCError
except ImportError:  # mcp < 2.0.0
    from mcp.shared.exceptions import McpError as _RPCError

from mcpsec.models import (
    PromptInfo,
    ResourceInfo,
    ServerProfile,
    ToolInfo,
)
from mcpsec.ui import console


@dataclass
class RPCErrorResult:
    """A JSON-RPC error frame returned by the server, normalized to look like a CallToolResult."""

    code: int
    message: str
    data: Any = None
    isError: bool = True
    content: list[Any] = field(default_factory=list)
    is_rpc_error: bool = True

    def __post_init__(self) -> None:
        if not self.content:
            payload = json.dumps(
                {"error": {"code": self.code, "message": self.message, "data": self.data}},
                default=str,
            )
            self.content = [SimpleNamespace(type="text", text=payload)]


@dataclass
class MalformedToolResult:
    """A non-standard tools/call reply recovered from a CallToolResult ValidationError."""

    raw: dict[str, Any]
    isError: bool = False
    content: list[Any] = field(default_factory=list)
    is_malformed: bool = True

    def __post_init__(self) -> None:
        if not self.content:
            payload = json.dumps(self.raw, default=str)
            self.content = [SimpleNamespace(type="text", text=payload)]


class MCPSecClient:
    """Client that connects to an MCP server and enumerates its attack surface."""

    def __init__(self, use_stdio_relay: bool = True):
        self.session: ClientSession | None = None
        self._exit_stack = AsyncExitStack()
        self._profile: ServerProfile | None = None
        self.use_stdio_relay = use_stdio_relay
        self._side_channel_path: str | None = None
        self._tool_stdout_corruptions: list[tuple[str, str]] = []

    def side_channel_mark(self) -> int:
        """Return the current byte offset of the stdio side-channel log, or 0."""
        if not self._side_channel_path:
            return 0
        try:
            return os.path.getsize(self._side_channel_path)
        except OSError:
            return 0

    def _read_side_channel_from(self, mark: int) -> str:
        """Read and join decoded JSONL side-channel chunks written since mark."""
        if not self._side_channel_path:
            return ""
        try:
            with open(self._side_channel_path, "rb") as f:
                f.seek(max(0, mark))
                raw = f.read()
        except OSError:
            return ""
        if not raw:
            return ""
        parts: list[str] = []
        for line in raw.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except (ValueError, UnicodeDecodeError):
                continue
            if isinstance(rec, dict):
                data = rec.get("data")
                if isinstance(data, str) and data:
                    parts.append(data)
        if not parts:
            return ""
        joined = parts[0]
        for part in parts[1:]:
            if not joined.endswith("\n") and not part.startswith("\n"):
                joined += "\n"
            joined += part
        return joined

    def side_channel_since(self, mark: int, wait: float = 0.0) -> str:
        """Return out-of-band stdout captured since mark, optionally polling up to wait seconds."""
        if not self._side_channel_path:
            return ""
        out = self._read_side_channel_from(mark)
        if out or wait <= 0.0:
            return out
        deadline = time.monotonic() + wait
        while time.monotonic() < deadline:
            remaining = deadline - time.monotonic()
            time.sleep(min(0.05, max(0.0, remaining)))
            out = self._read_side_channel_from(mark)
            if out:
                return out
        return out

    def get_stdout_corruption(self) -> tuple[str, str] | None:
        """Return the first (tool_name, captured_text) corruption seen during a tool call."""
        if not self._tool_stdout_corruptions:
            return None
        return self._tool_stdout_corruptions[0]

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb):
        await self.close()

    async def connect_stdio(
        self,
        command: str,
        args: list[str] | None = None,
        env: dict | None = None,
        use_relay: bool | None = None,
    ) -> ServerProfile:
        """Connect to an MCP server via stdio transport."""
        if not args:
            parts = shlex.split(command, posix=(sys.platform != "win32"))
            executable = parts[0]

            # Cross-platform executable resolution
            resolved = None
            if sys.platform == "win32":
                # Windows: check for .cmd, .exe, .bat
                for ext in [".cmd", ".exe", ".bat", ""]:
                    resolved = shutil.which(executable + ext)
                    if resolved:
                        break
            else:
                resolved = shutil.which(executable)

            if resolved:
                executable = resolved

            command = executable
            args = parts[1:] if len(parts) > 1 else []

        console.print(f"  [dim]Debug: Executing {command} with args {args}[/dim]")

        relay_on = self.use_stdio_relay if use_relay is None else use_relay
        if relay_on:
            sc_fd = tempfile.NamedTemporaryFile(
                prefix="mcpsec_sc_", suffix=".jsonl", delete=False
            )
            self._side_channel_path = sc_fd.name
            sc_fd.close()
            server_params = StdioServerParameters(
                command=sys.executable,
                args=[
                    "-m",
                    "mcpsec.client.stdio_relay",
                    "--side-channel",
                    self._side_channel_path,
                    "--",
                    command,
                    *(args or []),
                ],
                env=env or os.environ.copy(),
            )
        else:
            self._side_channel_path = None
            server_params = StdioServerParameters(
                command=command,
                args=args,
                env=env or os.environ.copy(),
            )

        stdio_transport = await self._exit_stack.enter_async_context(stdio_client(server_params))
        read_stream, write_stream = stdio_transport
        self.session = await self._exit_stack.enter_async_context(
            ClientSession(read_stream, write_stream)
        )
        await self._initialize()
        return await self._enumerate()

    async def connect_http(self, url: str, headers: dict | None = None) -> ServerProfile:
        """Connect to an MCP server via streamable HTTP transport."""
        try:
            from mcp.client.streamable_http import create_mcp_http_client

            http_client = create_mcp_http_client(headers=headers or {})
        except ImportError:  # mcp < 2.0.0
            http_client = None

        if http_client is not None:
            http_transport = await self._exit_stack.enter_async_context(
                streamable_http_client(url=url, http_client=http_client)
            )
        else:
            http_transport = await self._exit_stack.enter_async_context(
                streamable_http_client(url=url, headers=headers)
            )
        read_stream, write_stream = http_transport[0], http_transport[1]
        self.session = await self._exit_stack.enter_async_context(
            ClientSession(read_stream, write_stream)
        )
        await self._initialize()
        return await self._enumerate()

    async def _initialize(self):
        """Initialize the session, preferring the stateless server/discover probe."""
        if not self.session:
            raise RuntimeError("Not connected")
        try:
            await self.session.discover()
        except Exception:
            await self.session.initialize()

    async def call_tool(
        self, tool_name: str, arguments: dict[str, Any], timeout: float = 30.0
    ) -> Any:
        """Call a tool on the connected MCP server. Returns the raw result.

        Args:
            timeout: Maximum seconds to wait for the tool to respond (default 30s).
        """
        if not self.session:
            raise RuntimeError("Not connected to any MCP server")
        sc_mark = self.side_channel_mark()
        try:
            result = await asyncio.wait_for(
                self.session.call_tool(tool_name, arguments),
                timeout=timeout,
            )
            return result
        except asyncio.TimeoutError:
            raise TimeoutError(f"Tool '{tool_name}' did not respond within {timeout}s")
        except _RPCError as e:
            err = getattr(e, "error", None)
            code = getattr(e, "code", None)
            if code is None and err is not None:
                code = getattr(err, "code", -32603)
            if code is None:
                code = -32603
            message = getattr(e, "message", None)
            if message is None and err is not None:
                message = getattr(err, "message", str(e))
            if message is None:
                message = str(e)
            data = getattr(e, "data", None)
            if data is None and err is not None:
                data = getattr(err, "data", None)
            # When the stdio server process dies mid-call, the SDK synthesizes
            # CONNECTION_CLOSED (-32000, "Connection closed") as an RPC error.
            # Re-raise so callers still see a real transport failure.
            if code == -32000 and str(message).strip().lower() == "connection closed":
                raise
            return RPCErrorResult(code=code, message=message, data=data)
        except ValidationError as e:
            if e.title != "CallToolResult":
                raise
            raw_dict = None
            for err in e.errors():
                candidate = err.get("input")
                if isinstance(candidate, dict):
                    raw_dict = candidate
                    break
            if raw_dict is None:
                raise
            raw_err = raw_dict.get("error")
            if isinstance(raw_err, dict) and ("code" in raw_err or "message" in raw_err):
                raw_code = raw_err.get("code", -32603)
                try:
                    code = int(raw_code)
                except (TypeError, ValueError):
                    code = -32603
                message = str(raw_err.get("message", ""))
                data = raw_err.get("data")
                return RPCErrorResult(code=code, message=message, data=data)
            if isinstance(raw_err, str):
                return RPCErrorResult(code=-32603, message=raw_err, data=raw_dict)
            return MalformedToolResult(raw=raw_dict)
        finally:
            if self._side_channel_path and len(self._tool_stdout_corruptions) < 10:
                captured = self.side_channel_since(sc_mark, wait=0.0)
                if captured:
                    self._tool_stdout_corruptions.append((tool_name, captured))

    async def _enumerate(self) -> ServerProfile:
        """Enumerate all tools, resources, and prompts from the server."""
        if not self.session:
            raise RuntimeError("Not connected")

        profile = ServerProfile()

        # ── Enumerate Tools ──────────────────────────────────────────────
        try:
            tools_result = await self.session.list_tools()
            for tool in tools_result.tools:
                params = {}
                raw_schema = {}
                input_schema = getattr(tool, "inputSchema", None) or getattr(
                    tool, "input_schema", None
                )
                if input_schema and "properties" in input_schema:
                    raw_schema = input_schema
                    for param_name, param_def in input_schema["properties"].items():
                        param_type = param_def.get("type", "any")
                        params[param_name] = param_type

                annotations = {}
                if hasattr(tool, "annotations") and tool.annotations:
                    ann = tool.annotations
                    if hasattr(ann, "model_dump"):
                        annotations = ann.model_dump(exclude_none=True)
                    elif isinstance(ann, dict):
                        annotations = ann

                profile.tools.append(
                    ToolInfo(
                        name=tool.name,
                        description=tool.description or "",
                        parameters=params,
                        annotations=annotations,
                        raw_schema=raw_schema,
                    )
                )
        except Exception as e:
            console.print(f"  [warning]⚠ Failed to enumerate tools: {e}[/warning]")

        # ── Enumerate Resources ──────────────────────────────────────────
        try:
            resources_result = await self.session.list_resources()
            for res in resources_result.resources:
                profile.resources.append(
                    ResourceInfo(
                        uri=str(res.uri),
                        name=res.name or "",
                        description=res.description or "",
                        mime_type=res.mimeType or "",
                    )
                )
        except Exception:
            pass  # Resources are optional

        # ── Enumerate Prompts ────────────────────────────────────────────
        try:
            prompts_result = await self.session.list_prompts()
            for prompt in prompts_result.prompts:
                args = []
                if prompt.arguments:
                    for arg in prompt.arguments:
                        args.append(
                            {
                                "name": arg.name,
                                "description": arg.description or "",
                                "required": arg.required if hasattr(arg, "required") else False,
                            }
                        )
                profile.prompts.append(
                    PromptInfo(
                        name=prompt.name,
                        description=prompt.description or "",
                        arguments=args,
                    )
                )
        except Exception:
            pass  # Prompts are optional

        # ── Capture Server Capabilities ──────────────────────────────────
        try:
            if hasattr(self.session, "get_server_capabilities"):
                server_caps = self.session.get_server_capabilities()
                if server_caps:
                    if hasattr(server_caps, "model_dump"):
                        profile.capabilities = server_caps.model_dump(
                            by_alias=True, exclude_none=True
                        )
                    elif hasattr(server_caps, "dict"):
                        profile.capabilities = server_caps.dict(by_alias=True, exclude_none=True)
                    elif isinstance(server_caps, dict):
                        profile.capabilities = server_caps
        except Exception:
            pass

        self._profile = profile
        return profile

    @property
    def profile(self) -> ServerProfile | None:
        return self._profile

    async def close(self):
        """Clean up connections."""
        try:
            await self._exit_stack.aclose()
        finally:
            if self._side_channel_path:
                try:
                    os.unlink(self._side_channel_path)
                except OSError:
                    pass
                self._side_channel_path = None

