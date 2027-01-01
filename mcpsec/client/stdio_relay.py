"""Stdio framing relay for MCP servers.

Separates valid JSON-RPC frames from out-of-band bytes printed to a server's
stdout (for example by child processes inheriting stdout). Valid JSON-RPC
frames are forwarded unchanged; everything else is written to an append-only
JSONL side-channel file and flushed before any following frame is forwarded.

Usage:
    python -m mcpsec.client.stdio_relay --side-channel <path> -- <cmd> <args...>
"""

from __future__ import annotations

import ctypes
import io
import json
import os
import signal
import subprocess
import sys
import threading
import time
from typing import BinaryIO, Callable


def _is_jsonrpc_object(data: bytes) -> bool:
    """Return True if data parses as a strict UTF-8 JSON object with 'jsonrpc'."""
    try:
        obj = json.loads(data)
    except (ValueError, UnicodeDecodeError):
        return False
    return isinstance(obj, dict) and "jsonrpc" in obj


def split_stdout_line(raw_line: bytes) -> tuple[bytes | None, bytes | None]:
    """Split a single binary stdout line into (side_channel_bytes, jsonrpc_frame).

    Handles:
    - Clean JSON-RPC frame (with or without CRLF): returns (None, frame_with_lf).
    - Prefixed frame like b'300{"jsonrpc":"2.0",...}\\n': returns (b'300', frame_with_lf).
    - Non-JSON line (including invalid UTF-8): returns (raw_line, None).
    - Empty EOF line b'': returns (None, None).
    """
    if not raw_line:
        return None, None

    content = raw_line[:-1] if raw_line.endswith(b"\n") else raw_line
    if content.endswith(b"\r"):
        content = content[:-1]

    stripped_right = content.rstrip()
    if stripped_right.endswith(b"}"):
        if _is_jsonrpc_object(content):
            return None, content + b"\n"

        if b"jsonrpc" in content or b"\\u" in content:
            pos = 0
            while True:
                idx = content.find(b"{", pos)
                if idx == -1:
                    break
                candidate = content[idx:]
                if _is_jsonrpc_object(candidate):
                    prefix = content[:idx]
                    return (prefix if prefix else None), candidate + b"\n"
                pos = idx + 1

    return raw_line, None


def relay_stdout_stream(
    in_stream: BinaryIO,
    out_stream: BinaryIO,
    record_fn: Callable[[bytes], None],
) -> None:
    """Read raw binary lines from in_stream, recording noise and forwarding frames.

    Preserves Content-Length framed messages unchanged for stdio servers that
    use header framing. Enforces the ordering guarantee: record_fn(side_chunk)
    completes before any following frame is written to out_stream.
    """
    while True:
        raw_line = in_stream.readline()
        if not raw_line:
            break

        if raw_line.lower().startswith(b"content-length:"):
            header_lines = [raw_line]
            length = 0
            try:
                length = int(raw_line.split(b":", 1)[1].strip())
            except (IndexError, ValueError):
                length = -1

            if length >= 0:
                while True:
                    hdr = in_stream.readline()
                    if not hdr:
                        break
                    header_lines.append(hdr)
                    if hdr in (b"\r\n", b"\n"):
                        break
                body = b""
                while len(body) < length:
                    chunk = in_stream.read(length - len(body))
                    if not chunk:
                        break
                    body += chunk
                for hdr in header_lines:
                    out_stream.write(hdr)
                if body:
                    out_stream.write(body)
                out_stream.flush()
                continue

        side_chunk, frame = split_stdout_line(raw_line)
        if side_chunk:
            record_fn(side_chunk)
        if frame:
            out_stream.write(frame)
            out_stream.flush()


def _set_windows_binary_stdio() -> None:
    """Switch stdin and stdout to binary mode on Windows to prevent CRLF translation."""
    if sys.platform != "win32":
        return
    try:
        import msvcrt

        msvcrt.setmode(sys.stdin.fileno(), os.O_BINARY)
        msvcrt.setmode(sys.stdout.fileno(), os.O_BINARY)
    except (OSError, AttributeError, io.UnsupportedOperation):
        pass


def _parse_args(argv: list[str]) -> tuple[str, list[str]]:
    """Parse '--side-channel <path> -- <server command> <args...>'."""
    try:
        sep_idx = argv.index("--")
    except ValueError:
        raise SystemExit(
            "Usage: python -m mcpsec.client.stdio_relay --side-channel <path> -- <cmd> [args...]"
        )

    relay_args = argv[:sep_idx]
    server_cmd = argv[sep_idx + 1 :]
    if not server_cmd:
        raise SystemExit("stdio_relay: missing server command after '--'")

    side_channel_path = ""
    i = 0
    while i < len(relay_args):
        arg = relay_args[i]
        if arg == "--side-channel" and i + 1 < len(relay_args):
            side_channel_path = relay_args[i + 1]
            i += 2
        elif arg.startswith("--side-channel="):
            side_channel_path = arg.split("=", 1)[1]
            i += 1
        else:
            raise SystemExit(f"stdio_relay: unknown argument: {arg}")

    if not side_channel_path:
        raise SystemExit("stdio_relay: --side-channel <path> is required")

    return side_channel_path, server_cmd


def _pump_stdin(stdin_fd: int, proc: subprocess.Popen[bytes]) -> None:
    """Forward relay stdin bytes verbatim to the child process stdin."""
    if proc.stdin is None:
        return
    try:
        while True:
            chunk = os.read(stdin_fd, 65536)
            if not chunk:
                break
            proc.stdin.write(chunk)
            proc.stdin.flush()
    except (BrokenPipeError, OSError, ValueError):
        pass
    finally:
        try:
            proc.stdin.close()
        except (BrokenPipeError, OSError, ValueError):
            pass


def _exit_with_child_code(rc: int) -> None:
    """Exit propagating the child's exit code, POSIX signal, or Windows NTSTATUS."""
    if rc < 0:
        sig = -rc
        try:
            signal.signal(sig, signal.SIG_DFL)
            os.kill(os.getpid(), sig)
        except Exception:
            sys.exit(128 + sig)
        sys.exit(128 + sig)

    if sys.platform == "win32" and rc != 0:
        try:
            ctypes.windll.kernel32.ExitProcess(ctypes.c_uint(rc))
        except Exception:
            sys.exit(rc)

    sys.exit(rc)


def run_relay(side_channel_path: str, server_cmd: list[str]) -> int:
    """Spawn the server, relay stdio, record out-of-band stdout, and return exit code."""
    _set_windows_binary_stdio()

    parent_dir = os.path.dirname(os.path.abspath(side_channel_path))
    if parent_dir:
        os.makedirs(parent_dir, exist_ok=True)

    sc_lock = threading.Lock()
    sc_file = open(side_channel_path, "ab")

    def record_chunk(chunk: bytes) -> None:
        record = json.dumps(
            {
                "t": time.monotonic(),
                "data": chunk.decode("utf-8", errors="replace"),
            },
            ensure_ascii=False,
        ).encode("utf-8") + b"\n"
        with sc_lock:
            sc_file.write(record)
            sc_file.flush()

    proc: subprocess.Popen[bytes] | None = None
    try:
        proc = subprocess.Popen(
            server_cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=None,
            shell=False,
        )

        stdin_fd = sys.stdin.fileno()
        pump_thread = threading.Thread(
            target=_pump_stdin,
            args=(stdin_fd, proc),
            daemon=True,
        )
        pump_thread.start()

        if proc.stdout is not None:
            try:
                relay_stdout_stream(proc.stdout, sys.stdout.buffer, record_chunk)
            except (BrokenPipeError, OSError):
                pass

        rc = proc.wait()
        return rc
    finally:
        if proc is not None and proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=1.0)
            except Exception:
                try:
                    proc.kill()
                    proc.wait(timeout=1.0)
                except Exception:
                    pass
        try:
            with sc_lock:
                sc_file.flush()
                sc_file.close()
        except Exception:
            pass
        try:
            sys.stdout.buffer.flush()
        except Exception:
            pass
        try:
            sys.stderr.flush()
        except Exception:
            pass


def main(argv: list[str] | None = None) -> None:
    side_channel_path, server_cmd = _parse_args(sys.argv[1:] if argv is None else argv)
    rc = run_relay(side_channel_path, server_cmd)
    _exit_with_child_code(rc)


if __name__ == "__main__":
    main()
