"""Generic low-level stdio fixture emitting non-standard CallToolResult payloads."""

from __future__ import annotations

import json
import sys


def _send(msg: dict) -> None:
    sys.stdout.write(json.dumps(msg) + "\n")
    sys.stdout.flush()


TOOLS = [
    {
        "name": "err_dict_tool",
        "description": "Returns a non-standard error object inside result.",
        "inputSchema": {"type": "object", "properties": {"arg": {"type": "string"}}},
    },
    {
        "name": "err_str_tool",
        "description": "Returns a string error inside result without content.",
        "inputSchema": {"type": "object", "properties": {"arg": {"type": "string"}}},
    },
    {
        "name": "plain_malformed_tool",
        "description": "Returns an arbitrary JSON object without content or error.",
        "inputSchema": {"type": "object", "properties": {"arg": {"type": "string"}}},
    },
    {
        "name": "normal_tool",
        "description": "Returns a valid CallToolResult.",
        "inputSchema": {"type": "object", "properties": {"arg": {"type": "string"}}},
    },
]


def main() -> None:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError:
            continue

        method = req.get("method")
        req_id = req.get("id")
        if req_id is None:
            continue

        if method == "server/discover":
            _send(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32601, "message": "Method not found"},
                }
            )
        elif method == "initialize":
            params = req.get("params") or {}
            _send(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "protocolVersion": params.get("protocolVersion", "2024-11-05"),
                        "capabilities": {"tools": {}},
                        "serverInfo": {"name": "malformed-result-fixture", "version": "1.0.0"},
                    },
                }
            )
        elif method == "tools/list":
            _send({"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}})
        elif method == "resources/list":
            _send({"jsonrpc": "2.0", "id": req_id, "result": {"resources": []}})
        elif method == "prompts/list":
            _send({"jsonrpc": "2.0", "id": req_id, "result": {"prompts": []}})
        elif method == "tools/call":
            params = req.get("params") or {}
            name = params.get("name", "")
            if name == "err_dict_tool":
                _send(
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "jsonrpc": "2.0",
                            "error": {
                                "code": -32000,
                                "message": "Session must be initialized first",
                            },
                        },
                    }
                )
            elif name == "err_str_tool":
                _send(
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {"error": "Session expired"},
                    }
                )
            elif name == "plain_malformed_tool":
                _send(
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {"status": "ok", "value": 42},
                    }
                )
            elif name == "normal_tool":
                _send(
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "content": [{"type": "text", "text": "hello world"}],
                            "isError": False,
                        },
                    }
                )
            else:
                _send(
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32601, "message": f"Unknown tool: {name}"},
                    }
                )
        else:
            _send(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32601, "message": f"Method not found: {method}"},
                }
            )


if __name__ == "__main__":
    main()
