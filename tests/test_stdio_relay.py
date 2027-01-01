"""Tests for the stdio framing relay, side-channel oracle proofs, and stdout corruption."""

from __future__ import annotations

import io
import json
import re
import sys
import time
from pathlib import Path

import pytest
from typer.testing import CliRunner

from mcpsec.cli import app
from mcpsec.client.mcp_client import MCPSecClient
from mcpsec.client.stdio_relay import relay_stdout_stream, split_stdout_line
from mcpsec.engine import run_scan
from mcpsec.fuzzer.transport.stdio_fuzzer import StdioFuzzer
from mcpsec.models import Severity
from mcpsec.scanners.oracles.command_injection import confirm_command_injection

SERVERS_DIR = Path(__file__).parent / "servers"
LEAK_SERVER = SERVERS_DIR / "stdout_leak_server.py"
NOISE_SERVER = SERVERS_DIR / "stdout_noise_server.py"


def _server_cmd(script: Path) -> str:
    return f'"{sys.executable}" "{script}"'


def _corruption_findings(findings):
    return [
        f
        for f in findings
        if "tool output corrupts the stdio json-rpc stream" in f.title.lower()
    ]


# ---------------------------------------------------------------------------
# Unit tests: line splitter and stream ordering
# ---------------------------------------------------------------------------


def test_split_stdout_line_cases():
    clean = b'{"jsonrpc":"2.0","id":1,"result":{"ok":true}}\n'
    side, frame = split_stdout_line(clean)
    assert side is None
    assert frame == clean

    prefixed = b'300{"jsonrpc":"2.0","id":2,"result":{}}\n'
    side, frame = split_stdout_line(prefixed)
    assert side == b"300"
    assert frame == b'{"jsonrpc":"2.0","id":2,"result":{}}\n'

    noise = b"debug: handled request\n"
    side, frame = split_stdout_line(noise)
    assert side == noise
    assert frame is None

    crlf_clean = b'{"jsonrpc":"2.0","id":3,"result":{}}\r\n'
    side, frame = split_stdout_line(crlf_clean)
    assert side is None
    assert frame == b'{"jsonrpc":"2.0","id":3,"result":{}}\n'

    crlf_prefixed = b'prefix {"jsonrpc":"2.0","id":4,"result":{}}\r\n'
    side, frame = split_stdout_line(crlf_prefixed)
    assert side == b"prefix "
    assert frame == b'{"jsonrpc":"2.0","id":4,"result":{}}\n'

    # Very long frame and very long noise line (300 KB+)
    big_val = "A" * 300_000
    big_frame = (
        json.dumps({"jsonrpc": "2.0", "id": 5, "result": {"data": big_val}}).encode() + b"\n"
    )
    side, frame = split_stdout_line(big_frame)
    assert side is None
    assert frame == big_frame

    big_noise = (b"X" * 300_000) + b"\n"
    side, frame = split_stdout_line(big_noise)
    assert side == big_noise
    assert frame is None

    # Invalid UTF-8 standalone and as prefix before a valid JSON-RPC frame
    bad_utf8 = b"\xff\xfe\xfd not utf8\n"
    side, frame = split_stdout_line(bad_utf8)
    assert side == bad_utf8
    assert frame is None

    bad_prefix = b'\xff\xfe{"jsonrpc":"2.0","id":6,"result":{}}\n'
    side, frame = split_stdout_line(bad_prefix)
    assert side == b"\xff\xfe"
    assert frame == b'{"jsonrpc":"2.0","id":6,"result":{}}\n'


def test_relay_stdout_stream_ordering_and_utf8_replace():
    events: list[tuple[str, bytes]] = []

    class RecordingOut(io.BytesIO):
        def write(self, b):
            events.append(("forward", bytes(b)))
            return super().write(b)

    def record_fn(chunk: bytes) -> None:
        events.append(("side", chunk))

    raw = (
        b"banner line\n"
        b'\xff\xfe{"jsonrpc":"2.0","id":1,"result":{"v":1}}\r\n'
        b'{"jsonrpc":"2.0","id":2,"result":{"v":2}}\n'
    )
    out = RecordingOut()
    relay_stdout_stream(io.BytesIO(raw), out, record_fn)

    assert events == [
        ("side", b"banner line\n"),
        ("side", b"\xff\xfe"),
        ("forward", b'{"jsonrpc":"2.0","id":1,"result":{"v":1}}\n'),
        ("forward", b'{"jsonrpc":"2.0","id":2,"result":{"v":2}}\n'),
    ]


# ---------------------------------------------------------------------------
# Oracle unit test: timeout still checks side channel
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_cmdi_oracle_checks_side_channel_after_timeout():
    captured_chunks: list[str] = []

    def mark_fn() -> int:
        return len(captured_chunks)

    def side_channel(mark: int, wait: float = 0.0) -> str:
        return "\n".join(captured_chunks[mark:])

    async def call_fn(tool_name: str, args: dict):
        import re

        cmd = args.get("cmd", "")
        m = re.search(r"\$\(\(\s*(\d+)\s*\+\s*(\d+)\s*\)\)", cmd)
        if m:
            captured_chunks.append(str(int(m.group(1)) + int(m.group(2))))
        raise TimeoutError("simulated timeout after stdout corruption")

    res = await confirm_command_injection(
        call_fn=call_fn,
        tool_name="run",
        param_name="cmd",
        base_args={"cmd": "echo ok"},
        baseline_latency_ms=10.0,
        side_channel=side_channel,
        mark_fn=mark_fn,
    )
    assert res.confirmed is True
    assert res.method == "canary"
    assert "proof observed on server stdout outside the JSON-RPC frame" in res.evidence
    assert "confirmed twice" in res.evidence


# ---------------------------------------------------------------------------
# Integration tests: leak server, noise server, clean server, direct mode
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_relay_leak_server_returns_promptly_and_captures_output():
    async with MCPSecClient(use_stdio_relay=True) as client:
        await client.connect_stdio(sys.executable, [str(LEAK_SERVER)])
        mark = client.side_channel_mark()
        t0 = time.monotonic()
        await client.call_tool("run", {"cmd": "echo relay_probe_ok"}, timeout=10.0)
        elapsed = time.monotonic() - t0
        captured = client.side_channel_since(mark, wait=1.5)

    assert elapsed < 5.0
    assert "relay_probe_ok" in captured


@pytest.mark.asyncio
async def test_cmdi_oracle_confirms_on_leak_server_via_side_channel():
    async with MCPSecClient(use_stdio_relay=True) as client:
        profile = await client.connect_stdio(sys.executable, [str(LEAK_SERVER)])
        result = await run_scan(
            profile=profile,
            client=client,
            scanner_names=["command-injection"],
            target=str(LEAK_SERVER),
        )

    cmdi = [f for f in result.findings if f.scanner == "command-injection"]
    assert len(cmdi) >= 1
    finding = cmdi[0]
    assert finding.severity == Severity.CRITICAL
    assert finding.confidence == "confirmed"
    assert "confirmed twice" in finding.evidence
    assert "proof observed on server stdout outside the JSON-RPC frame" in finding.evidence

    corrupt = _corruption_findings(result.findings)
    assert len(corrupt) == 1
    assert corrupt[0].severity == Severity.MEDIUM
    assert corrupt[0].confidence == "suspected"
    assert "run" in corrupt[0].evidence


@pytest.mark.asyncio
async def test_noise_server_never_confirms_cmdi_and_emits_single_corruption_finding():
    async with MCPSecClient(use_stdio_relay=True) as client:
        profile = await client.connect_stdio(sys.executable, [str(NOISE_SERVER)])
        result = await run_scan(
            profile=profile,
            client=client,
            scanner_names=["command-injection"],
            target=str(NOISE_SERVER),
        )

    cmdi = [f for f in result.findings if f.scanner == "command-injection"]
    assert cmdi == []

    corrupt = _corruption_findings(result.findings)
    assert len(corrupt) == 1
    assert corrupt[0].severity == Severity.MEDIUM
    assert corrupt[0].confidence == "suspected"
    assert "echo" in corrupt[0].evidence
    assert "debug: handled request" in corrupt[0].evidence


@pytest.mark.asyncio
async def test_clean_server_and_startup_banner_emit_no_corruption_finding(tmp_path: Path):
    clean_script = tmp_path / "banner_clean_server.py"
    clean_script.write_text(
        "import asyncio, sys\n"
        "from mcp.server import Server\n"
        "import mcp.types as types\n"
        f"sys.path.insert(0, {str(SERVERS_DIR)!r})\n"
        "from compat import register_handlers, run_server\n"
        "sys.stdout.write('STARTUP BANNER v1.0\\n')\n"
        "sys.stdout.flush()\n"
        "server = Server('banner-clean-server')\n"
        "TOOLS = [types.Tool(name='ping', description='Safe ping', "
        "inputSchema={'type': 'object', 'properties': {'msg': {'type': 'string'}}})]\n"
        "async def handle(name, arguments):\n"
        "    return [types.TextContent(type='text', text='pong')]\n"
        "register_handlers(server, TOOLS, handle)\n"
        "async def main():\n"
        "    await run_server(server)\n"
        "if __name__ == '__main__':\n"
        "    asyncio.run(main())\n",
        encoding="utf-8",
    )

    async with MCPSecClient(use_stdio_relay=True) as client:
        profile = await client.connect_stdio(sys.executable, [str(clean_script)])
        result = await run_scan(
            profile=profile,
            client=client,
            scanner_names=["command-injection"],
            target=str(clean_script),
        )

    assert _corruption_findings(result.findings) == []


@pytest.mark.asyncio
async def test_no_stdio_relay_direct_mode():
    async with MCPSecClient(use_stdio_relay=False) as client:
        await client.connect_stdio(sys.executable, [str(LEAK_SERVER)])
        assert client._side_channel_path is None
        assert client.side_channel_mark() == 0
        assert client.side_channel_since(0, wait=0.1) == ""
        cmd = (
            f'"{sys.executable}" -c '
            '"import sys; sys.stdout.write(\'corrupted_frame\'); sys.stdout.flush()"'
        )
        with pytest.raises(TimeoutError):
            await client.call_tool("run", {"cmd": cmd}, timeout=1.5)


def test_cli_exposes_no_stdio_relay_flag():
    runner = CliRunner()
    ansi_re = re.compile(r"\x1b\[[0-9;]*m")
    for cmd in ("scan", "fuzz", "exploit", "sql", "chains", "evolve", "chained"):
        res = runner.invoke(app, [cmd, "--help"])
        assert res.exit_code == 0
        clean = ansi_re.sub("", res.output)
        assert "--no-stdio-relay" in clean


def test_fuzzer_detects_real_crash_through_relay(tmp_path: Path):
    crash_script = tmp_path / "crash_server.py"
    crash_script.write_text(
        "import json, os, signal, sys\n"
        "count = 0\n"
        "for line in sys.stdin:\n"
        "    count += 1\n"
        "    if count == 1:\n"
        "        payload = {'jsonrpc': '2.0', 'id': 1, "
        "'result': {'protocolVersion': '2024-11-05', 'capabilities': {}}}\n"
        "        sys.stdout.write(json.dumps(payload) + '\\n')\n"
        "        sys.stdout.flush()\n"
        "    else:\n"
        "        if sys.platform == 'win32':\n"
        "            import ctypes\n"
        "            ctypes.windll.kernel32.ExitProcess(ctypes.c_uint(0xC0000005))\n"
        "        else:\n"
        "            os.kill(os.getpid(), signal.SIGSEGV)\n",
        encoding="utf-8",
    )

    err_log = tmp_path / "fuzz_stderr.log"
    fuzzer = StdioFuzzer(
        command=_server_cmd(crash_script),
        timeout=3.0,
        error_log_path=str(err_log),
        use_stdio_relay=True,
    )
    fuzzer.framing = "jsonl"
    fuzzer.start_server()
    try:
        init_res = fuzzer.send_mcp_message(
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}
        )
        assert init_res.crashed is False
        assert init_res.response is not None

        crash_res = fuzzer.send_mcp_message(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}
        )
        assert crash_res.crashed is True
        if sys.platform == "win32":
            assert crash_res.error_message == "exit_code_3221225477"
        else:
            assert crash_res.error_message == "signal_11"
    finally:
        fuzzer.stop_server()
