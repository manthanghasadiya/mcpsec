"""Command Injection Oracle — confirms command injection vulnerabilities by effect.

Distinguishes actual command execution from argument reflection using:
1. Arithmetic computed canary evaluated via shell expansion.
2. Baseline-aware differential time-based confirmation.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
import inspect
import math
import re
import secrets
from typing import Any, Callable


@dataclass
class OracleResult:
    """Result of an oracle confirmation attempt."""

    confirmed: bool
    method: str | None = None  # "canary" | "timing" | None
    evidence: str = ""
    payload: str = ""


async def _invoke_call_fn(
    call_fn: Callable[..., Any], tool_name: str, args: dict[str, Any]
) -> tuple[str, float]:
    """Invoke call_fn which may be sync or async, returning (response_text, elapsed_seconds)."""
    res = call_fn(tool_name, args)
    if inspect.isawaitable(res):
        res = await res
    if isinstance(res, tuple) and len(res) >= 2:
        return str(res[0]), float(res[1])
    if isinstance(res, str):
        return res, 0.0
    return str(res), 0.0


_BACKTICK_CMD_RE = re.compile(r"`[^`]+`")
_SHELL_CONSTRUCT_TOKENS = (
    "$((",
    "expr ",
    "echo ",
    "set /a",
    "Write-Output",
    "[int](",
)

TIMING_TEMPLATES: list[tuple[str, str]] = [
    ("posix", "; sleep {D}"),
    ("posix", "$(sleep {D})"),
    ("windows", "& timeout {D}"),
    ("posix", "| sleep {D}"),
    ("windows", "& ping -n {N} 127.0.0.1 >nul"),
    ("windows", "| ping -n {N} 127.0.0.1 >nul"),
    ("interpreter-escape", "!sleep {D}"),
    ("interpreter-escape", "!ping -n {N} 127.0.0.1 >nul"),
    ("interpreter-escape", "!!sleep {D}"),
    ("interpreter-escape", "!!ping -n {N} 127.0.0.1 >nul"),
    ("interpreter-escape", "; !sleep {D}"),
    ("interpreter-escape", "; !ping -n {N} 127.0.0.1 >nul"),
]


def _payload_has_shell_construct(payload: str) -> bool:
    """Return True only when payload contains a shell-specific construct."""
    if any(tok in payload for tok in _SHELL_CONSTRUCT_TOKENS):
        return True
    return bool(_BACKTICK_CMD_RE.search(payload))


def _is_timeout_response(resp_text: str) -> bool:
    """Return True when a response text represents a client/tool timeout."""
    lower = (resp_text or "").lower()
    return (
        "[timeout]" in lower
        or "did not respond within" in lower
        or "timed out" in lower
    )


def build_computed_canary_payloads(a: int | str, b: int | str) -> list[str]:
    """Build computed arithmetic canary payloads across common separators.

    The proof string str(a + b) is NEVER present as a substring in any payload sent.
    Only shell evaluation of arithmetic expansions yields the sum.
    """
    substitutions = [
        f"$(( {a} + {b} ))",
        f"$(({a}+{b}))",
        f"`expr {a} + {b}`",
        f"echo $(( {a} + {b} ))",
        f"echo $(({a}+{b}))",
        f"echo `expr {a} + {b}`",
    ]
    prefixes = ["", "; ", "| ", "& ", "\n", "&& ", "|| "]
    payloads = []
    for sub in substitutions:
        for prefix in prefixes:
            p = f"{prefix}{sub}"
            if p not in payloads:
                payloads.append(p)
    return [p for p in payloads if _payload_has_shell_construct(p)]


def build_windows_canary_payloads(a: int | str, b: int | str) -> list[str]:
    """Build computed arithmetic canary payloads for Windows cmd.exe and PowerShell."""
    payloads: list[str] = []
    cmd_sub = f"set /a {a}+{b}"
    for prefix in ("", "& ", "&& ", "| ", "|| ", "\n"):
        p = f"{prefix}{cmd_sub}"
        if p not in payloads:
            payloads.append(p)
    # PowerShell forms must include a shell-only cmdlet/cast and a chain separator.
    for ps_sub in (f"Write-Output ({a}+{b})", f"[int]({a}+{b})"):
        for prefix in ("; ", "& "):
            p = f"{prefix}{ps_sub}"
            if p not in payloads:
                payloads.append(p)
    return [p for p in payloads if _payload_has_shell_construct(p)]


def build_interpreter_escape_payloads(a: int | str, b: int | str) -> list[str]:
    """Build arithmetic canary payloads wrapped in interpreter shell-escape prefixes."""
    escape_templates = (
        "!{cmd}",
        "!!{cmd}",
        "! {cmd}",
        "\\! {cmd}",
        ".shell {cmd}",
        ".system {cmd}",
        "shell {cmd}",
        "system {cmd}",
    )
    inner_cmds = (f"echo $(( {a} + {b} ))", f"set /a {a}+{b}")
    payloads: list[str] = []
    for tmpl in escape_templates:
        for cmd in inner_cmds:
            escaped = tmpl.format(cmd=cmd)
            for prefix in ("", "; ", "\n"):
                p = f"{prefix}{escaped}"
                if p not in payloads:
                    payloads.append(p)
    return [p for p in payloads if _payload_has_shell_construct(p)]


def _take_mark(mark_fn: Callable[[], int] | None) -> int | None:
    """Safely capture a side-channel mark offset."""
    if not callable(mark_fn):
        return None
    try:
        mark = mark_fn()
    except Exception:
        return None
    if isinstance(mark, int) and not isinstance(mark, bool):
        return mark
    return None


async def _read_side_channel(
    side_channel: Callable[[int, float], Any] | None,
    mark: int | None,
    wait: float = 0.0,
) -> str:
    """Read text captured on the side channel since mark."""
    if not callable(side_channel) or mark is None:
        return ""
    try:
        if inspect.iscoroutinefunction(side_channel):
            res = await side_channel(mark, wait)
        elif wait > 0.0:
            res = await asyncio.to_thread(side_channel, mark, wait)
        else:
            res = side_channel(mark, wait)
            if inspect.isawaitable(res):
                res = await res
    except Exception:
        return ""
    return res if isinstance(res, str) else ""


def _is_timeout_exception(exc: Exception) -> bool:
    """Return True if an exception indicates a call timeout."""
    return isinstance(exc, (TimeoutError, asyncio.TimeoutError)) or _is_timeout_response(
        str(exc)
    )


async def _verify_second_canary(
    call_fn: Callable[..., Any],
    tool_name: str,
    param_name: str,
    base_args: dict[str, Any],
    payload_builder: Callable[[int | str, int | str], list[str]] = build_computed_canary_payloads,
    side_channel: Callable[[int, float], Any] | None = None,
    mark_fn: Callable[[], int] | None = None,
) -> tuple[bool, int, int, str]:
    while True:
        a2 = secrets.randbelow(900_000_000) + 100_000_000
        b2 = secrets.randbelow(900_000_000) + 100_000_000
        proof2 = str(a2 + b2)
        canary_payloads2 = payload_builder(a2, b2)
        if not any(proof2 in p for p in canary_payloads2):
            break

    proof2_re = re.compile(rf"(?<!\d){re.escape(proof2)}(?!\d)")
    family_mark = _take_mark(mark_fn)
    for p2 in canary_payloads2:
        test_args2 = dict(base_args)
        test_args2[param_name] = p2
        call_mark = _take_mark(mark_fn)
        resp2 = ""
        timed_out = False
        try:
            resp2, _ = await _invoke_call_fn(call_fn, tool_name, test_args2)
            timed_out = _is_timeout_response(resp2)
        except Exception as exc:
            if _is_timeout_exception(exc):
                timed_out = True
            else:
                continue
        if proof2_re.search(resp2):
            return True, a2, b2, proof2
        if side_channel is not None and call_mark is not None:
            sc2 = await _read_side_channel(side_channel, call_mark, 1.5 if timed_out else 0.0)
            if proof2_re.search(sc2):
                return True, a2, b2, proof2

    if side_channel is not None and family_mark is not None:
        sc_family = await _read_side_channel(side_channel, family_mark, 0.0)
        if proof2_re.search(sc_family):
            return True, a2, b2, proof2
        after_mark = _take_mark(mark_fn)
        if after_mark is not None:
            sc_late = await _read_side_channel(side_channel, after_mark, 1.5)
            if proof2_re.search(sc_late):
                return True, a2, b2, proof2

    return False, a2, b2, proof2


async def confirm_command_injection(
    call_fn: Callable[..., Any],
    tool_name: str,
    param_name: str,
    base_args: dict[str, Any] | None = None,
    baseline_latency_ms: float = 0.0,
    side_channel: Callable[[int, float], Any] | None = None,
    mark_fn: Callable[[], int] | None = None,
) -> OracleResult:
    """Confirm command execution via computed canary or baseline-aware timing.

    Args:
        call_fn: Callable(tool_name, args) -> (response_text, elapsed_seconds)
        tool_name: The target MCP tool name
        param_name: The parameter under test
        base_args: Baseline/template arguments dictionary
        baseline_latency_ms: Measured baseline latency of the tool in milliseconds
        side_channel: Optional callable(mark, wait) returning out-of-band stdout since mark
        mark_fn: Optional callable() returning current side-channel byte offset

    Returns:
        OracleResult with confirmation status, method, evidence, and triggering payload.
    """
    base_args = dict(base_args or {})

    # ═══════════════════════════════════════════════════════════════
    # METHOD 1: Arithmetic computed canary expansion
    # ═══════════════════════════════════════════════════════════════
    canary_families: list[tuple[str, Callable[[int | str, int | str], list[str]]]] = [
        ("posix", build_computed_canary_payloads),
        ("windows", build_windows_canary_payloads),
        ("interpreter-escape", build_interpreter_escape_payloads),
    ]

    while True:
        a = secrets.randbelow(900_000_000) + 100_000_000
        b = secrets.randbelow(900_000_000) + 100_000_000
        proof = str(a + b)
        family_payloads = [(name, builder, builder(a, b)) for name, builder in canary_families]
        if not any(proof in p for _, _, plist in family_payloads for p in plist):
            break

    proof_re = re.compile(rf"(?<!\d){re.escape(proof)}(?!\d)")
    canary_failed_reverify = False

    for family_name, builder, canary_payloads in family_payloads:
        if canary_failed_reverify:
            break
        family_mark = _take_mark(mark_fn)
        hit_source = ""
        hit_payload = ""

        for payload in canary_payloads:
            test_args = dict(base_args)
            test_args[param_name] = payload
            call_mark = _take_mark(mark_fn)
            resp_text = ""
            timed_out = False

            try:
                resp_text, elapsed = await _invoke_call_fn(call_fn, tool_name, test_args)
                timed_out = _is_timeout_response(resp_text)
            except Exception as exc:
                if _is_timeout_exception(exc):
                    timed_out = True
                else:
                    continue

            if proof_re.search(resp_text):
                hit_source = "proof observed in tool reply"
                hit_payload = payload
                break

            if side_channel is not None and call_mark is not None:
                sc_text = await _read_side_channel(
                    side_channel, call_mark, 1.5 if timed_out else 0.0
                )
                if proof_re.search(sc_text):
                    hit_source = "proof observed on server stdout outside the JSON-RPC frame"
                    hit_payload = payload
                    break

        if not hit_source and side_channel is not None and family_mark is not None:
            sc_family = await _read_side_channel(side_channel, family_mark, 0.0)
            if proof_re.search(sc_family):
                hit_source = "proof observed on server stdout outside the JSON-RPC frame"
                hit_payload = canary_payloads[-1] if canary_payloads else ""
            else:
                after_mark = _take_mark(mark_fn)
                if after_mark is not None:
                    sc_late = await _read_side_channel(side_channel, after_mark, 1.5)
                    if proof_re.search(sc_late):
                        hit_source = (
                            "proof observed on server stdout outside the JSON-RPC frame"
                        )
                        hit_payload = canary_payloads[-1] if canary_payloads else ""

        if hit_source:
            # Check baseline absence in both reply and side channel
            baseline_has_proof = False
            base_mark = _take_mark(mark_fn)
            try:
                base_resp, _ = await _invoke_call_fn(call_fn, tool_name, dict(base_args))
                if proof_re.search(base_resp):
                    baseline_has_proof = True
            except Exception:
                pass

            if not baseline_has_proof and side_channel is not None and base_mark is not None:
                base_sc = await _read_side_channel(
                    side_channel,
                    base_mark,
                    0.2 if "server stdout" in hit_source else 0.0,
                )
                if proof_re.search(base_sc):
                    baseline_has_proof = True

            if not baseline_has_proof:
                verified, a2, b2, proof2 = await _verify_second_canary(
                    call_fn,
                    tool_name,
                    param_name,
                    base_args,
                    payload_builder=builder,
                    side_channel=side_channel,
                    mark_fn=mark_fn,
                )
                if verified:
                    return OracleResult(
                        confirmed=True,
                        method="canary",
                        evidence=(
                            f"arithmetic canary: {a} + {b} evaluated to {proof} "
                            f"(family={family_name}, {hit_source}, confirmed twice: "
                            f"{a}+{b}={proof}, {a2}+{b2}={proof2})"
                        ),
                        payload=hit_payload,
                    )
            # Re-verification failed: do not fall through to a false timing confirmation
            # off the same coincidence; continue to the timing method as an independent check.
            canary_failed_reverify = True
            break

    # ═══════════════════════════════════════════════════════════════
    # METHOD 2: Baseline-aware differential time-based confirmation
    # ═══════════════════════════════════════════════════════════════
    base_sec = max(0.0, float(baseline_latency_ms) / 1000.0)
    d1 = max(5, int(math.ceil(base_sec)) + 4)
    d2 = d1 + 2

    for family_name, tmpl in TIMING_TEMPLATES:
        p1 = tmpl.format(D=d1, N=d1 + 1)
        args1 = dict(base_args)
        args1[param_name] = p1

        try:
            resp1, elapsed1 = await _invoke_call_fn(call_fn, tool_name, args1)
        except Exception:
            # Timeouts and transport errors are not valid timing observations.
            continue
        if _is_timeout_response(resp1):
            continue

        # Check if elapsed1 is delayed relative to baseline and expected d1
        if elapsed1 >= (base_sec + d1 * 0.8) and elapsed1 >= (base_sec + d1 - 1.0):
            # Verify with d2 to confirm timing scales with sleep duration (differential)
            p2 = tmpl.format(D=d2, N=d2 + 1)
            args2 = dict(base_args)
            args2[param_name] = p2

            try:
                resp2, elapsed2 = await _invoke_call_fn(call_fn, tool_name, args2)
            except Exception:
                continue
            if _is_timeout_response(resp2):
                continue

            # Confirm scaling: elapsed2 should be at least (d2 - d1) * 0.7 longer than elapsed1
            if elapsed2 >= (base_sec + d2 * 0.8) and (elapsed2 - elapsed1) >= ((d2 - d1) * 0.7):
                return OracleResult(
                    confirmed=True,
                    method="timing",
                    evidence=(
                        f"Baseline-aware differential delay confirmed ({family_name}): "
                        f"{elapsed1:.2f}s (sleep {d1}s) and {elapsed2:.2f}s (sleep {d2}s) "
                        f"against baseline {base_sec:.2f}s"
                    ),
                    payload=p1,
                )

    return OracleResult(
        confirmed=False,
        method=None,
        evidence="No command execution confirmed",
        payload="",
    )


def confirm_command_injection_sync(
    call_fn: Callable[..., Any],
    tool_name: str,
    param_name: str,
    base_args: dict[str, Any] | None = None,
    baseline_latency_ms: float = 0.0,
    side_channel: Callable[[int, float], Any] | None = None,
    mark_fn: Callable[[], int] | None = None,
) -> OracleResult:
    """Synchronous helper for confirm_command_injection."""
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        loop = None

    if loop and loop.is_running():
        import concurrent.futures

        with concurrent.futures.ThreadPoolExecutor() as pool:
            return pool.submit(
                asyncio.run,
                confirm_command_injection(
                    call_fn,
                    tool_name,
                    param_name,
                    base_args,
                    baseline_latency_ms,
                    side_channel=side_channel,
                    mark_fn=mark_fn,
                ),
            ).result()
    else:
        return asyncio.run(
            confirm_command_injection(
                call_fn,
                tool_name,
                param_name,
                base_args,
                baseline_latency_ms,
                side_channel=side_channel,
                mark_fn=mark_fn,
            )
        )
