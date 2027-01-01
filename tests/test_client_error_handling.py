"""Tests for #55: JSON-RPC error frames reach scanners and classifiers intact."""

from __future__ import annotations

import sys

import pytest

from mcpsec.client.mcp_client import MCPSecClient, RPCErrorResult
from mcpsec.models import ServerProfile, ToolInfo
from mcpsec.scanners import (
    code_execution,
    command_injection,
    info_leak,
    path_traversal,
    sql_rce,
    ssrf,
    template_injection,
)
from mcpsec.scanners import idor as idor_scanner
from mcpsec.scanners.oracles import (
    deserialization as deser_oracle,
)
from mcpsec.scanners.oracles import (
    sql_injection as sql_oracle,
)
from mcpsec.scanners.response_classifier import Verdict, classify_response


@pytest.mark.asyncio
async def test_rpc_error_32603_returned_and_extracted():
    """-32603 JSON-RPC error returns RPCErrorResult and extractors expose its text."""
    async with MCPSecClient() as client:
        await client.connect_stdio(sys.executable, ["tests/servers/rpc_error_server.py"])
        result = await client.call_tool("sql_error_tool", {"query": "'"})

    assert isinstance(result, RPCErrorResult)
    assert result.code == -32603
    assert "OperationalError" in result.message
    assert result.isError is True
    assert result.is_rpc_error is True

    extracted = [
        template_injection.TemplateInjectionScanner()._extract_text(result),
        code_execution.CodeExecutionScanner()._extract_text(result),
        sql_rce.SQLInjectionRCEScanner()._extract_response_text(result),
        sql_oracle._extract_text(result),
        deser_oracle._extract_text(result),
        command_injection._extract_response(result),
        path_traversal._extract_response(result),
        ssrf._extract_response(result),
        idor_scanner._extract_response(result),
        info_leak._extract_response(result),
    ]
    for text in extracted:
        assert "OperationalError" in text


@pytest.mark.asyncio
async def test_rpc_error_32602_echo_is_safe_and_yields_zero_findings():
    """-32602 echoing a payload classifies SAFE and produces no cmdi or sqli findings."""
    async with MCPSecClient() as client:
        await client.connect_stdio(sys.executable, ["tests/servers/rpc_error_server.py"])
        payload = "'; sqlite3.OperationalError; uid=0(root)"
        result = await client.call_tool("schema_reject_tool", {"input": payload})
        assert isinstance(result, RPCErrorResult)
        assert result.code == -32602

        text = command_injection._extract_response(result)
        assert classify_response(text, result) == Verdict.SAFE

        restricted_profile = ServerProfile(
            tools=[
                ToolInfo(
                    name="schema_reject_tool",
                    description="Rejects with -32602",
                    parameters={"input": "string"},
                    raw_schema={
                        "type": "object",
                        "properties": {"input": {"type": "string"}},
                        "required": ["input"],
                    },
                )
            ]
        )

        cmdi = command_injection.CommandInjectionScanner()
        sqli = sql_rce.SQLInjectionRCEScanner()
        cmdi_findings = await cmdi.scan(restricted_profile, client)
        sqli_findings = await sqli.scan(restricted_profile, client)

    assert cmdi_findings == []
    assert sqli_findings == []


@pytest.mark.asyncio
async def test_rpc_error_32603_with_uid_leak_is_confirmed():
    """-32603 carrying uid=0(root) gid=0(root) is no longer treated as SAFE."""
    async with MCPSecClient() as client:
        await client.connect_stdio(sys.executable, ["tests/servers/rpc_error_server.py"])
        result = await client.call_tool("uid_leak_error_tool", {"cmd": "id"})

    assert isinstance(result, RPCErrorResult)
    assert result.code == -32603
    text = command_injection._extract_response(result)
    assert classify_response(text, result) == Verdict.CONFIRMED


@pytest.mark.asyncio
async def test_server_killed_mid_call_raises_not_rpc_error_result():
    """A server exiting abruptly mid-call must raise instead of returning RPCErrorResult."""
    async with MCPSecClient() as client:
        await client.connect_stdio(sys.executable, ["tests/servers/rpc_error_server.py"])
        with pytest.raises(Exception):
            await client.call_tool("crash_mid_call", {"trigger": "boom"}, timeout=5.0)


@pytest.mark.asyncio
async def test_tool_timeout_still_raises_timeout_error():
    """Timeouts must keep raising TimeoutError."""
    async with MCPSecClient() as client:
        await client.connect_stdio(sys.executable, ["tests/servers/rpc_error_server.py"])
        with pytest.raises(TimeoutError):
            await client.call_tool("hang_tool", {"delay": "30"}, timeout=0.5)
