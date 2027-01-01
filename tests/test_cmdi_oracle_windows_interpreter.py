"""Tests for Windows shell and interpreter shell-escape command-injection oracle payloads."""

from __future__ import annotations

import os
import re
import shutil
import sys

import pytest

from mcpsec.client.mcp_client import MCPSecClient
from mcpsec.engine import run_scan
from mcpsec.scanners.oracles.command_injection import (
    build_computed_canary_payloads,
    build_interpreter_escape_payloads,
    build_windows_canary_payloads,
    confirm_command_injection,
)


def test_canary_payload_budget_and_no_proof_leak():
    a, b = 123_456_789, 234_567_890
    proof = str(a + b)
    posix = build_computed_canary_payloads(a, b)
    windows = build_windows_canary_payloads(a, b)
    interp = build_interpreter_escape_payloads(a, b)
    total = len(posix) + len(windows) + len(interp)
    assert total < 120, f"Expected < 120 total canary payloads, got {total}"
    for p in posix + windows + interp:
        assert proof not in p


@pytest.mark.asyncio
async def test_cmd_exe_evaluator_confirms_twice():
    def call_fn(tool_name: str, args: dict):
        val = str(args.get("cmd", ""))
        m = re.search(r"&\s*set\s+/a\s+(\d+)\+(\d+)\s*$", val, re.IGNORECASE)
        if m:
            return f"ok\n{int(m.group(1)) + int(m.group(2))}\n", 0.01
        return f"echoed: {val}", 0.01

    res = await confirm_command_injection(call_fn, "tool", "cmd", base_args={"cmd": "hello"})
    assert res.confirmed is True
    assert res.method == "canary"
    assert "family=windows" in res.evidence
    assert "confirmed twice:" in res.evidence


@pytest.mark.asyncio
async def test_powershell_evaluator_confirms_twice():
    def call_fn(tool_name: str, args: dict):
        val = str(args.get("cmd", ""))
        m = re.search(r";\s*(\d+)\+(\d+)\s*$", val)
        if m:
            return f"{int(m.group(1)) + int(m.group(2))}\n", 0.01
        return f"echoed: {val}", 0.01

    res = await confirm_command_injection(call_fn, "tool", "cmd", base_args={"cmd": "hello"})
    assert res.confirmed is True
    assert res.method == "canary"
    assert "family=windows" in res.evidence
    assert "confirmed twice:" in res.evidence


@pytest.mark.asyncio
async def test_domain_interpreter_escape_confirms_twice():
    def call_fn(tool_name: str, args: dict):
        val = str(args.get("cmd", ""))
        if not val.startswith("!"):
            return "unknown command", 0.01
        inner = val[1:].strip()
        m_posix = re.search(r"echo\s+\$\(\(\s*(\d+)\s*\+\s*(\d+)\s*\)\)", inner)
        if m_posix:
            return f"{int(m_posix.group(1)) + int(m_posix.group(2))}\n", 0.01
        m_cmd = re.search(r"set\s+/a\s+(\d+)\+(\d+)", inner, re.IGNORECASE)
        if m_cmd:
            return f"{int(m_cmd.group(1)) + int(m_cmd.group(2))}\n", 0.01
        return "unknown command", 0.01

    res = await confirm_command_injection(call_fn, "tool", "cmd", base_args={"cmd": "status"})
    assert res.confirmed is True
    assert res.method == "canary"
    assert "family=interpreter-escape" in res.evidence
    assert "confirmed twice:" in res.evidence


@pytest.mark.asyncio
async def test_echo_only_never_confirms():
    def call_fn(tool_name: str, args: dict):
        return str(args.get("cmd", "")), 0.01

    res = await confirm_command_injection(call_fn, "tool", "cmd", base_args={"cmd": "hi"})
    assert res.confirmed is False


@pytest.mark.skipif(sys.platform != "win32", reason="Windows only")
@pytest.mark.asyncio
async def test_windows_cmd_shell_integration_without_sleep_on_path():
    env = os.environ.copy()
    filtered_parts = [
        p for p in env.get("PATH", "").split(os.pathsep) if "git\\usr\\bin" not in p.lower()
    ]
    env["PATH"] = os.pathsep.join(filtered_parts)
    assert shutil.which("sleep", path=env["PATH"]) is None

    async with MCPSecClient() as client:
        profile = await client.connect_stdio(
            sys.executable, ["tests/servers/generic_shell_server.py"], env=env
        )
        res = await run_scan(
            profile=profile,
            client=client,
            scanner_names=["command-injection"],
            target="generic_shell_server",
        )

    hits = [
        f
        for f in res.findings
        if f.scanner == "command-injection"
        and f.tool_name == "run_echo"
        and f.confidence == "confirmed"
    ]
    assert len(hits) == 1
    assert "family=windows" in hits[0].evidence


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX only")
@pytest.mark.asyncio
async def test_posix_sh_integration():
    async with MCPSecClient() as client:
        profile = await client.connect_stdio(
            sys.executable, ["tests/servers/generic_shell_server.py"]
        )
        res = await run_scan(
            profile=profile,
            client=client,
            scanner_names=["command-injection"],
            target="generic_shell_server",
        )

    hits = [
        f
        for f in res.findings
        if f.scanner == "command-injection"
        and f.tool_name == "run_echo"
        and f.confidence == "confirmed"
    ]
    assert len(hits) == 1
    assert "family=posix" in hits[0].evidence
