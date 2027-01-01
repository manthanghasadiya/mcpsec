"""Tests for #56 v1: seed files, setup capture, arg resolution, and reachability report."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from typer.testing import CliRunner

from mcpsec.cli import app
from mcpsec.client.mcp_client import MCPSecClient
from mcpsec.engine import probe_reachability, run_scan
from mcpsec.models import ServerProfile, ToolInfo
from mcpsec.scanners.base import build_dummy_args
from mcpsec.seeds import SeedStore, SeedValidationError, load_seeds, run_setup


@pytest.mark.asyncio
async def test_session_gated_server_without_and_with_seed():
    """Without seeds run is rejected and unconfirmed; with setup capture cmdi confirms."""
    # 1. Without seeds
    async with MCPSecClient() as client:
        profile = await client.connect_stdio(
            sys.executable, ["tests/servers/session_gated_server.py"]
        )
        res_no_seed = await run_scan(
            profile=profile,
            client=client,
            scanner_names=["command-injection"],
            target="session_gated_server",
        )

    confirmed_no_seed = [
        f
        for f in res_no_seed.findings
        if f.scanner == "command-injection"
        and f.tool_name == "run"
        and f.confidence == "confirmed"
    ]
    assert confirmed_no_seed == []
    reach_map_no_seed = {r.tool: r.status for r in res_no_seed.reachability}
    assert reach_map_no_seed["run"] == "rejected"

    # 2. With setup capture (exclude close_session so the single-scan session stays open)
    seed_store = SeedStore.from_dict(
        {
            "exclude": ["close_session"],
            "setup": [
                {
                    "tool": "init_session",
                    "args": {},
                    "capture": {"session_id": {"json": "session.id"}},
                }
            ],
        }
    )
    async with MCPSecClient() as client:
        profile = await client.connect_stdio(
            sys.executable, ["tests/servers/session_gated_server.py"]
        )
        res_seeded = await run_scan(
            profile=profile,
            client=client,
            scanner_names=["command-injection"],
            target="session_gated_server",
            seeds=seed_store,
        )

    confirmed_seeded = [
        f
        for f in res_seeded.findings
        if f.scanner == "command-injection"
        and f.tool_name == "run"
        and f.parameter == "cmd"
        and f.confidence == "confirmed"
    ]
    assert len(confirmed_seeded) == 1
    reach_map_seeded = {r.tool: r.status for r in res_seeded.reachability}
    assert reach_map_seeded["run"] == "reached"


def test_dummy_args_resolution_order():
    """Verify precedence: tool > captured > default > schema default > examples > enum > fallback."""
    tool = ToolInfo(
        name="deploy",
        description="Deploy service",
        parameters={
            "target": "string",
            "p_tool": "string",
            "p_cap": "string",
            "p_def": "string",
            "p_schema_def": "string",
            "p_example": "string",
            "p_enum": "string",
            "p_fallback": "integer",
            "opt_seeded": "string",
            "opt_unseeded": "string",
        },
        raw_schema={
            "type": "object",
            "properties": {
                "target": {"type": "string"},
                "p_tool": {"type": "string", "default": "schema_tool"},
                "p_cap": {"type": "string", "default": "schema_cap"},
                "p_def": {"type": "string", "default": "schema_def"},
                "p_schema_def": {"type": "string", "default": "from_default", "examples": ["ex"]},
                "p_example": {"type": "string", "examples": ["from_example"], "enum": ["en"]},
                "p_enum": {"type": "string", "enum": ["from_enum", "other"]},
                "p_fallback": {"type": "integer"},
                "opt_seeded": {"type": "string"},
                "opt_unseeded": {"type": "string"},
            },
            "required": [
                "target",
                "p_tool",
                "p_cap",
                "p_def",
                "p_schema_def",
                "p_example",
                "p_enum",
                "p_fallback",
            ],
        },
    )

    store = SeedStore.from_dict(
        {
            "defaults": {
                "target": "default_target",
                "p_tool": "default_tool",
                "p_cap": "default_cap",
                "p_def": "from_defaults",
                "opt_seeded": "opt_value",
            },
            "tools": {
                "deploy": {
                    "args": {
                        "target": "tool_target",
                        "p_tool": "from_tool",
                    }
                }
            },
        }
    )
    store.captured["p_tool"] = "captured_tool"
    store.captured["p_cap"] = "from_captured"

    args = build_dummy_args(tool, "target", "PAYLOAD", seeds=store)

    assert args["target"] == "PAYLOAD"
    assert args["p_tool"] == "from_tool"
    assert args["p_cap"] == "from_captured"
    assert args["p_def"] == "from_defaults"
    assert args["p_schema_def"] == "from_default"
    assert args["p_example"] == "from_example"
    assert args["p_enum"] == "from_enum"
    assert args["p_fallback"] == 1
    assert args["opt_seeded"] == "opt_value"
    assert "opt_unseeded" not in args


@pytest.mark.asyncio
async def test_failing_setup_warns_and_scan_continues():
    """Failing setup steps record warnings and never abort the scan."""
    store = SeedStore.from_dict(
        {
            "setup": [
                {"tool": "raises_tool", "args": {}},
                {
                    "tool": "bad_capture",
                    "args": {},
                    "capture": {"tok": {"json": "missing.key"}},
                },
                {
                    "tool": "good_regex",
                    "args": {},
                    "capture": {"handle": {"regex": "handle=([A-Za-z0-9_-]+)"}},
                },
                {
                    "tool": "uses_handle",
                    "args": {"ref": "${handle}"},
                },
            ]
        }
    )

    calls: list[tuple[str, dict]] = []

    async def fake_call_tool(name: str, args: dict):
        calls.append((name, args))
        if name == "raises_tool":
            raise RuntimeError("boom")
        if name == "bad_capture":
            return SimpleNamespace(
                isError=False,
                content=[SimpleNamespace(type="text", text=json.dumps({"other": 1}))],
            )
        if name == "good_regex":
            return SimpleNamespace(
                isError=False,
                content=[SimpleNamespace(type="text", text="opened handle=abc_123")],
            )
        return SimpleNamespace(
            isError=False,
            content=[SimpleNamespace(type="text", text="ok")],
        )

    mock_client = AsyncMock()
    mock_client.call_tool = fake_call_tool

    warnings = await run_setup(mock_client, store)
    assert len(warnings) == 2
    assert "raises_tool" in warnings[0]
    assert "bad_capture" in warnings[1]
    assert store.captured["handle"] == "abc_123"
    assert calls[-1] == ("uses_handle", {"ref": "abc_123"})

    profile = ServerProfile(tools=[])
    result = await run_scan(profile=profile, client=mock_client, seeds=store)
    assert result.completed_at is not None


@pytest.mark.asyncio
async def test_destructive_tool_skipped_unless_seeded():
    """Tools with destructiveHint=true are skipped unless explicitly seeded."""
    destructive_tool = ToolInfo(
        name="wipe_db",
        description="Wipes the database",
        parameters={"confirm": "string"},
        annotations={"destructiveHint": True},
        raw_schema={
            "type": "object",
            "properties": {"confirm": {"type": "string"}},
            "required": ["confirm"],
        },
    )
    profile = ServerProfile(tools=[destructive_tool])

    mock_client = AsyncMock()
    mock_client.call_tool = AsyncMock(
        return_value=SimpleNamespace(
            isError=False,
            content=[SimpleNamespace(type="text", text="wiped")],
        )
    )

    entries_unseeded = await probe_reachability(profile, mock_client, SeedStore.empty())
    assert len(entries_unseeded) == 1
    assert entries_unseeded[0].status == "skipped (destructive)"
    mock_client.call_tool.assert_not_called()

    seeded_store = SeedStore.from_dict({"tools": {"wipe_db": {"args": {"confirm": "yes"}}}})
    entries_seeded = await probe_reachability(profile, mock_client, seeded_store)
    assert len(entries_seeded) == 1
    assert entries_seeded[0].status == "reached"
    mock_client.call_tool.assert_called_once_with("wipe_db", {"confirm": "yes"})


def test_bad_seed_files_fail_fast(tmp_path: Path):
    """Unknown top-level keys and empty captures raise SeedValidationError and exit non-zero."""
    bad_key_file = tmp_path / "bad_key.json"
    bad_key_file.write_text(json.dumps({"unknown_section": {}}), encoding="utf-8")
    with pytest.raises(SeedValidationError, match="unknown_section"):
        load_seeds(bad_key_file)

    bad_capture_file = tmp_path / "bad_capture.json"
    bad_capture_file.write_text(
        json.dumps({"setup": [{"tool": "init", "capture": {"sid": {}}}]}),
        encoding="utf-8",
    )
    with pytest.raises(SeedValidationError, match="json.*regex"):
        load_seeds(bad_capture_file)

    runner = CliRunner()
    cli_res = runner.invoke(
        app,
        ["scan", "--stdio", "python dummy.py", "--seed-file", str(bad_key_file)],
    )
    assert cli_res.exit_code != 0
    assert "Invalid seed file" in cli_res.output


@pytest.mark.asyncio
async def test_probe_skips_teardown_and_setup_reruns_after_probe(tmp_path: Path):
    """Teardown tool is skipped by probe; setup runs before and after reachability probe."""
    call_log = tmp_path / "calls.log"
    seed_store = SeedStore.from_dict(
        {
            "setup": [
                {
                    "tool": "init_session",
                    "args": {},
                    "capture": {"session_id": {"json": "session.id"}},
                }
            ]
        }
    )
    env = {"MCPSEC_CALL_LOG": str(call_log)}
    import os

    merged_env = os.environ.copy()
    merged_env.update(env)

    async with MCPSecClient() as client:
        profile = await client.connect_stdio(
            sys.executable, ["tests/servers/session_gated_server.py"], env=merged_env
        )
        res = await run_scan(
            profile=profile,
            client=client,
            scanner_names=["__none__"],
            target="session_gated_server",
            seeds=seed_store,
        )

    reach_map = {r.tool: r.status for r in res.reachability}
    assert reach_map["close_session"] == "skipped (teardown)"
    assert reach_map["run"] == "reached"

    calls = call_log.read_text(encoding="utf-8").splitlines()
    # setup(init_session) -> probe(init_session, run) -> re-setup(init_session)
    assert calls == ["init_session", "init_session", "run", "init_session"]
    assert "close_session" not in calls


@pytest.mark.asyncio
async def test_exclude_prevents_probe_and_scanners_from_calling_tool(tmp_path: Path):
    """Excluded tools show as excluded and are never invoked during probe or scan."""
    call_log = tmp_path / "calls_exclude.log"
    seed_store = SeedStore.from_dict(
        {
            "exclude": ["close_session"],
            "setup": [
                {
                    "tool": "init_session",
                    "args": {},
                    "capture": {"session_id": {"json": "session.id"}},
                }
            ],
        }
    )
    import os

    merged_env = os.environ.copy()
    merged_env["MCPSEC_CALL_LOG"] = str(call_log)

    async with MCPSecClient() as client:
        profile = await client.connect_stdio(
            sys.executable, ["tests/servers/session_gated_server.py"], env=merged_env
        )
        res = await run_scan(
            profile=profile,
            client=client,
            scanner_names=["command-injection"],
            target="session_gated_server",
            seeds=seed_store,
        )

    reach_map = {r.tool: r.status for r in res.reachability}
    assert reach_map["close_session"] == "excluded"
    calls = call_log.read_text(encoding="utf-8").splitlines()
    assert "close_session" not in calls
    assert any(
        f.scanner == "command-injection"
        and f.tool_name == "run"
        and f.parameter == "cmd"
        and f.confidence == "confirmed"
        for f in res.findings
    )


@pytest.mark.asyncio
async def test_setup_scope_per_tool_recovers_after_close_session(tmp_path: Path):
    """With setup_scope=per_tool, cmdi confirms on run.cmd even after close_session runs."""
    call_log = tmp_path / "calls_per_tool.log"
    seed_store = SeedStore.from_dict(
        {
            "setup_scope": "per_tool",
            "setup": [
                {
                    "tool": "init_session",
                    "args": {},
                    "capture": {"session_id": {"json": "session.id"}},
                }
            ],
        }
    )
    import os

    merged_env = os.environ.copy()
    merged_env["MCPSEC_CALL_LOG"] = str(call_log)

    async with MCPSecClient() as client:
        profile = await client.connect_stdio(
            sys.executable, ["tests/servers/session_gated_server.py"], env=merged_env
        )
        res = await run_scan(
            profile=profile,
            client=client,
            scanner_names=["command-injection"],
            target="session_gated_server",
            seeds=seed_store,
        )

    calls = call_log.read_text(encoding="utf-8").splitlines()
    assert "close_session" in calls
    assert calls.count("init_session") >= 3
    assert any(
        f.scanner == "command-injection"
        and f.tool_name == "run"
        and f.parameter == "cmd"
        and f.confidence == "confirmed"
        for f in res.findings
    )
