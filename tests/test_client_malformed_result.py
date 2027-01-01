"""Tests for recovering malformed CallToolResult responses in MCPSecClient.call_tool."""

from __future__ import annotations

import json
import sys

import pytest

from mcpsec.client.mcp_client import MalformedToolResult, MCPSecClient, RPCErrorResult


@pytest.mark.asyncio
async def test_malformed_call_tool_results_recovered():
    """Non-standard result dicts are converted into RPCErrorResult or MalformedToolResult."""
    async with MCPSecClient() as client:
        await client.connect_stdio(sys.executable, ["tests/servers/malformed_result_server.py"])

        err_dict_res = await client.call_tool("err_dict_tool", {"arg": "x"})
        assert isinstance(err_dict_res, RPCErrorResult)
        assert err_dict_res.code == -32000
        assert "Session must be initialized first" in err_dict_res.message

        err_str_res = await client.call_tool("err_str_tool", {"arg": "x"})
        assert isinstance(err_str_res, RPCErrorResult)
        assert err_str_res.code == -32603
        assert err_str_res.message == "Session expired"
        assert err_str_res.data == {"error": "Session expired"}

        plain_res = await client.call_tool("plain_malformed_tool", {"arg": "x"})
        assert isinstance(plain_res, MalformedToolResult)
        assert plain_res.isError is False
        assert plain_res.is_malformed is True
        parsed = json.loads(plain_res.content[0].text)
        assert parsed == {"status": "ok", "value": 42}

        normal_res = await client.call_tool("normal_tool", {"arg": "x"})
        assert not isinstance(normal_res, (RPCErrorResult, MalformedToolResult))
        assert normal_res.isError is False
        assert normal_res.content[0].text == "hello world"
