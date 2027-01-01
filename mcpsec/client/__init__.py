"""MCP client package.

Exports are loaded lazily so running ``python -m mcpsec.client.stdio_relay``
stays stdlib-only with fast startup.
"""

__all__ = ["MalformedToolResult", "MCPSecClient", "RPCErrorResult"]


def __getattr__(name: str):
    if name in __all__:
        from mcpsec.client import mcp_client

        return getattr(mcp_client, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")

