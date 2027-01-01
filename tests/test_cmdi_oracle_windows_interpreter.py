"""Tests for Windows shell and interpreter shell-escape command-injection oracle payloads."""

from __future__ import annotations

import ast
import os
import re
import shutil
import sys

import pytest

from mcpsec.client.mcp_client import MCPSecClient
from mcpsec.engine import run_scan
from mcpsec.scanners.oracles.command_injection import (
    TIMING_TEMPLATES,
    _payload_has_shell_construct,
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
    assert len(TIMING_TEMPLATES) <= 14
    for p in posix + windows + interp:
        assert proof not in p


def test_all_canary_payloads_pass_shell_construct_guard():
    a, b = 111_222_333, 444_555_666
    bare_math_re = re.compile(r"^\s*\d+\s*\+\s*\d+\s*$")
    for builder in (
        build_computed_canary_payloads,
        build_windows_canary_payloads,
        build_interpreter_escape_payloads,
    ):
        payloads = builder(a, b)
        assert payloads
        for p in payloads:
            assert _payload_has_shell_construct(p), f"Missing shell construct: {p!r}"
            assert not bare_math_re.match(p), f"Bare arithmetic payload found: {p!r}"


def _safe_ast_calc(expr: str) -> int:
    node = ast.parse(expr, mode="eval").body

    def _eval(n: ast.AST) -> int:
        if (
            isinstance(n, ast.Constant)
            and isinstance(n.value, int)
            and not isinstance(n.value, bool)
        ):
            return n.value
        if isinstance(n, ast.BinOp) and isinstance(n.op, (ast.Add, ast.Sub, ast.Mult)):
            left = _eval(n.left)
            right = _eval(n.right)
            if isinstance(n.op, ast.Add):
                return left + right
            if isinstance(n.op, ast.Sub):
                return left - right
            return left * right
        raise ValueError("unsupported expression")

    return _eval(node)


@pytest.mark.asyncio
async def test_safe_ast_calculator_never_confirms():
    def calc_raw(tool_name: str, args: dict):
        try:
            return str(_safe_ast_calc(str(args.get("cmd", "")))), 0.01
        except Exception as exc:
            return f"error: {exc}", 0.01

    def calc_stripped(tool_name: str, args: dict):
        val = re.sub(r"\s+", "", str(args.get("cmd", "")))
        try:
            return str(_safe_ast_calc(val)), 0.01
        except Exception as exc:
            return f"error: {exc}", 0.01

    res_raw = await confirm_command_injection(calc_raw, "calc", "cmd", base_args={"cmd": "1+1"})
    assert res_raw.confirmed is False

    res_stripped = await confirm_command_injection(
        calc_stripped, "calc", "cmd", base_args={"cmd": "1+1"}
    )
    assert res_stripped.confirmed is False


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
        m = re.search(r";\s*Write-Output\s*\((\d+)\+(\d+)\)\s*$", val)
        if m:
            return f"{int(m.group(1)) + int(m.group(2))}\n", 0.01
        return f"echoed: {val}", 0.01

    res = await confirm_command_injection(call_fn, "tool", "cmd", base_args={"cmd": "hello"})
    assert res.confirmed is True
    assert res.method == "canary"
    assert "family=windows" in res.evidence
    assert "confirmed twice:" in res.evidence


@pytest.mark.asyncio
async def test_silent_interpreter_escape_timing_confirms():
    def call_fn(tool_name: str, args: dict):
        val = str(args.get("cmd", ""))
        m_sleep = re.match(r"^!sleep\s+(\d+)\s*$", val)
        if m_sleep:
            return "", float(m_sleep.group(1))
        m_ping = re.match(r"^!ping\s+-n\s+(\d+)\s+127\.0\.0\.1\s*>nul\s*$", val, re.IGNORECASE)
        if m_ping:
            return "", float(max(0, int(m_ping.group(1)) - 1))
        return "unknown command", 0.01

    res = await confirm_command_injection(
        call_fn, "tool", "cmd", base_args={"cmd": "status"}, baseline_latency_ms=10.0
    )
    assert res.confirmed is True
    assert res.method == "timing"
    assert "interpreter-escape" in res.evidence


@pytest.mark.asyncio
async def test_always_timeout_never_confirms():
    def call_raises(tool_name: str, args: dict):
        raise TimeoutError("Tool 'tool' did not respond within 30.0s")

    def call_sentinel(tool_name: str, args: dict):
        return "Tool 'tool' did not respond within 30.0s", 30.0

    res_raises = await confirm_command_injection(
        call_raises, "tool", "cmd", base_args={"cmd": "status"}, baseline_latency_ms=10.0
    )
    assert res_raises.confirmed is False

    res_sentinel = await confirm_command_injection(
        call_sentinel, "tool", "cmd", base_args={"cmd": "status"}, baseline_latency_ms=10.0
    )
    assert res_sentinel.confirmed is False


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
