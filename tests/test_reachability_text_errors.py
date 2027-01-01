"""Tests for plain-text rejection detection in probe_reachability."""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from mcpsec.client.mcp_client import RPCErrorResult
from mcpsec.engine import probe_reachability
from mcpsec.models import ServerProfile, ToolInfo
from mcpsec.seeds import SeedStore


def _make_profile(tool_name: str = "sample_tool") -> ServerProfile:
    return ServerProfile(
        tools=[
            ToolInfo(
                name=tool_name,
                description="Test tool",
                parameters={"id": "string"},
                raw_schema={
                    "type": "object",
                    "properties": {"id": {"type": "string"}},
                    "required": ["id"],
                },
            )
        ]
    )


def _plain_result(text: str, is_error: bool = False) -> SimpleNamespace:
    return SimpleNamespace(
        isError=is_error,
        content=[SimpleNamespace(type="text", text=text)],
    )


@pytest.mark.parametrize(
    "text",
    [
        "Error: repository not found",
        "error: invalid session id",
        '{"error": "invalid session"}',
        '{"errors": [{"message": "bad id"}]}',
        "Unknown id: mcpsec_test",
        'Traceback (most recent call last):\n  File "srv.py", line 1\nValueError: bad',
        "ZodError: Expected string, received number at path 'id'",
    ],
)
@pytest.mark.asyncio
async def test_plain_text_rejections_marked_rejected(text: str):
    """Non-error results containing plain-text rejection shapes are marked rejected."""
    mock_client = AsyncMock()
    mock_client.call_tool = AsyncMock(return_value=_plain_result(text, is_error=False))

    entries = await probe_reachability(_make_profile(), mock_client, SeedStore.empty())
    assert len(entries) == 1
    assert entries[0].status == "rejected"


@pytest.mark.parametrize(
    "text",
    [
        '{"result": [1, 2, 3], "error": null}',
        "Found 3 files",
        "Here are the logs:\n2026-01-01 error count: 0",
        "[]",
        "",
    ],
)
@pytest.mark.asyncio
async def test_normal_text_stays_reached(text: str):
    """Normal output (including mid-text 'error' or null error key) stays reached."""
    mock_client = AsyncMock()
    mock_client.call_tool = AsyncMock(return_value=_plain_result(text, is_error=False))

    entries = await probe_reachability(_make_profile(), mock_client, SeedStore.empty())
    assert len(entries) == 1
    assert entries[0].status == "reached"


@pytest.mark.asyncio
async def test_is_error_and_rpc_error_still_rejected():
    """Explicit isError=True and RPCErrorResult continue to classify as rejected."""
    mock_client = AsyncMock()
    mock_client.call_tool = AsyncMock(
        return_value=_plain_result("plain failure", is_error=True)
    )
    entries = await probe_reachability(_make_profile(), mock_client, SeedStore.empty())
    assert entries[0].status == "rejected"
    assert "plain failure" in entries[0].message

    mock_client.call_tool = AsyncMock(
        return_value=RPCErrorResult(code=-32602, message="Invalid params")
    )
    entries = await probe_reachability(_make_profile(), mock_client, SeedStore.empty())
    assert entries[0].status == "rejected"
    assert "Invalid params" in entries[0].message
