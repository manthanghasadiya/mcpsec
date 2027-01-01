"""
Scan engine - orchestrates scanner execution.
"""

from __future__ import annotations

import inspect
import json
import re
import uuid
from typing import Any

from rich import box
from rich.markup import escape
from rich.table import Table

from mcpsec.client.mcp_client import MCPSecClient
from mcpsec.models import (
    ReachabilityEntry,
    ScanResult,
    ServerProfile,
    Severity,
    TransportType,
    create_finding,
)
from mcpsec.scanners import SCANNERS
from mcpsec.scanners.base import (
    BaseScanner,
    _schema_parts,
    benign_value_for_param,
    build_dummy_args,
)
from mcpsec.seeds import SeedStore, StatefulClient, run_setup
from mcpsec.ui import console, get_progress, print_finding, print_section, print_summary

# ── Scanner Registry ─────────────────────────────────────────────────────────

ALL_SCANNERS: list[BaseScanner] = [scanner_class() for scanner_class in SCANNERS.values()]

SCANNER_MAP: dict[str, BaseScanner] = {s.name: s for s in ALL_SCANNERS}


def get_scanners(names: list[str] | None = None) -> list[BaseScanner]:
    """Get scanner instances by name, or all scanners if no names given."""
    if not names:
        return ALL_SCANNERS
    return [SCANNER_MAP[n] for n in names if n in SCANNER_MAP]


_TEXT_REJECTION_OPENING_RE = re.compile(
    r"^(error|err|exception|traceback|failed|failure|invalid|unknown|"
    r"not found|no such|missing|required|unauthorized|forbidden|"
    r"access denied|permission denied|cannot|could not|unable to)\b",
    re.IGNORECASE,
)
_JSON_ERROR_NON_SUBSTANTIVE_KEYS = frozenset(
    {"error", "errors", "ok", "success", "status", "code"}
)


_TEARDOWN_TOOL_RE = re.compile(
    r"(?:^|[_\-\s])(close|quit|exit|shutdown|disconnect|logout|logoff|"
    r"reset|teardown|destroy|kill|stop|terminate|unload|detach)(?:$|[_\-\s])",
    re.IGNORECASE,
)


def _is_teardown_tool(name: str) -> bool:
    """Return True when a tool name indicates session or server teardown."""
    return bool(_TEARDOWN_TOOL_RE.search(name))


def _looks_like_text_rejection(text: str, raw_result: Any = None) -> bool:
    """Return True when a non-error tool reply looks like a plain-text rejection."""
    stripped = (text or "").strip()
    if not stripped:
        return False

    # 1. JSON object with a non-empty top-level error/errors key and no other substantive keys.
    if stripped.startswith("{"):
        try:
            parsed = json.loads(stripped)
        except (json.JSONDecodeError, TypeError):
            parsed = None
        if isinstance(parsed, dict):
            has_error_val = any(k in parsed and bool(parsed[k]) for k in ("error", "errors"))
            if has_error_val:
                has_substantive_other = any(
                    k not in _JSON_ERROR_NON_SUBSTANTIVE_KEYS and bool(v)
                    for k, v in parsed.items()
                )
                if not has_substantive_other:
                    return True

    # 2. Error-shaped opening in the first 120 characters.
    if _TEXT_REJECTION_OPENING_RE.match(stripped[:120]):
        return True

    # 3. Shared classifier SAFE verdict (for example schema validation rejection text).
    from mcpsec.scanners.response_classifier import Verdict, classify_response

    if classify_response(stripped, raw_result) == Verdict.SAFE:
        return True

    return False


def _escape_control_chars(text: str, max_bytes: int = 120) -> str:
    """Truncate text to max_bytes of UTF-8 and escape control characters."""
    raw = (text or "").encode("utf-8", errors="replace")[:max_bytes]
    clipped = raw.decode("utf-8", errors="replace")
    out: list[str] = []
    for ch in clipped:
        if ch == "\r":
            out.append("\\r")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\t":
            out.append("\\t")
        elif ord(ch) < 32 or ord(ch) == 127:
            out.append(f"\\x{ord(ch):02x}")
        else:
            out.append(ch)
    return "".join(out)


def _extract_probe_text(result: Any) -> str:
    """Extract compact single-line text from a tool call result."""
    if result is None:
        return ""
    if isinstance(result, str):
        return result
    content = getattr(result, "content", None)
    if not content:
        return ""
    parts: list[str] = []
    for block in content:
        text = getattr(block, "text", None)
        if text is not None:
            parts.append(str(text))
    return " ".join(parts)


async def probe_reachability(
    profile: ServerProfile,
    client: MCPSecClient,
    seeds: SeedStore | None = None,
) -> list[ReachabilityEntry]:
    """Probe each tool once with benign arguments and classify reachability."""
    seed_store = seeds if seeds is not None else SeedStore.empty()
    entries: list[ReachabilityEntry] = []

    for tool in profile.tools:
        if seed_store.is_excluded(tool.name):
            entries.append(
                ReachabilityEntry(
                    tool=tool.name,
                    status="excluded",
                    message="excluded by seed file",
                )
            )
            continue

        annotations = tool.annotations or {}
        if bool(annotations.get("destructiveHint", False)) and not (
            seed_store.has_explicit_tool_seed(tool.name)
        ):
            entries.append(
                ReachabilityEntry(
                    tool=tool.name,
                    status="skipped (destructive)",
                    message="destructiveHint is true; add a tool seed to probe",
                )
            )
            continue

        if _is_teardown_tool(tool.name) and not seed_store.has_explicit_tool_seed(tool.name):
            entries.append(
                ReachabilityEntry(
                    tool=tool.name,
                    status="skipped (teardown)",
                    message=(
                        "teardown tool skipped to preserve session state; "
                        "add a tool seed to probe"
                    ),
                )
            )
            continue

        _, props = _schema_parts(tool)
        all_params = list((tool.parameters or {}).keys()) + [
            p for p in props.keys() if p not in (tool.parameters or {})
        ]
        first_param = all_params[0] if all_params else ""

        if first_param:
            benign_val = benign_value_for_param(
                tool, first_param, seeds=seed_store, string_default="test"
            )
            args = build_dummy_args(tool, first_param, benign_val, seeds=seed_store)
        else:
            args = build_dummy_args(tool, "", None, seeds=seed_store)

        try:
            res = await client.call_tool(tool.name, args)
        except Exception as exc:
            short_msg = str(exc).replace("\n", " ").strip()[:120]
            entries.append(ReachabilityEntry(tool=tool.name, status="error", message=short_msg))
            continue

        if getattr(res, "is_rpc_error", False):
            raw_msg = str(getattr(res, "message", "") or _extract_probe_text(res))
            short_msg = raw_msg.replace("\n", " ").strip()[:120]
            entries.append(ReachabilityEntry(tool=tool.name, status="rejected", message=short_msg))
        elif getattr(res, "isError", False):
            short_msg = _extract_probe_text(res).replace("\n", " ").strip()[:120]
            entries.append(ReachabilityEntry(tool=tool.name, status="rejected", message=short_msg))
        else:
            raw_text = _extract_probe_text(res)
            short_msg = raw_text.replace("\n", " ").strip()[:120]
            if _looks_like_text_rejection(raw_text, res):
                entries.append(
                    ReachabilityEntry(tool=tool.name, status="rejected", message=short_msg)
                )
            else:
                entries.append(
                    ReachabilityEntry(tool=tool.name, status="reached", message=short_msg)
                )

    return entries


def _print_reachability_table(entries: list[ReachabilityEntry]) -> None:
    """Render a compact reachability table and summary line."""
    if not entries:
        return

    print_section("Reachability", "")
    reached = sum(1 for e in entries if e.status == "reached")
    total = len(entries)

    try:
        table = Table(box=box.SIMPLE, show_header=True)
        table.add_column("Tool", style="cyan")
        table.add_column("Status")
        table.add_column("Message", style="dim", max_width=64)
        for entry in entries:
            if entry.status == "reached":
                status_str = f"[green]{entry.status}[/green]"
            elif entry.status == "rejected":
                status_str = f"[yellow]{entry.status}[/yellow]"
            elif entry.status == "error":
                status_str = f"[red]{entry.status}[/red]"
            else:
                status_str = f"[dim]{entry.status}[/dim]"
            table.add_row(escape(entry.tool), status_str, escape(entry.message))
        console.print(table)
    except Exception:
        for entry in entries:
            console.print(f"  {entry.tool}  {entry.status}  {entry.message}")

    console.print(
        f"  Reachability: {reached}/{total} tools accepted benign input. "
        "Tools marked rejected are not being exercised; add seeds for them with --seed-file."
    )


# ── Scan Engine ──────────────────────────────────────────────────────────────


async def run_scan(
    profile: ServerProfile,
    client: MCPSecClient | None = None,
    scanner_names: list[str] | None = None,
    target: str = "",
    transport: TransportType = TransportType.STDIO,
    oob_host: str | None = None,
    max_params_per_tool: int = 25,
    seeds: SeedStore | None = None,
    check_reachability: bool = True,
) -> ScanResult:
    """Run all selected scanners against a server profile."""

    seed_store = seeds if seeds is not None else SeedStore.empty()

    if client is not None and seed_store.config.setup and not seed_store.setup_completed:
        await run_setup(client, seed_store)

    if seed_store.config.exclude:
        scan_profile = profile.model_copy(
            update={"tools": [t for t in profile.tools if not seed_store.is_excluded(t.name)]}
        )
    else:
        scan_profile = profile

    scanners = get_scanners(scanner_names)
    for scanner in scanners:
        if hasattr(scanner, "oob_host"):
            scanner.oob_host = oob_host
        if hasattr(scanner, "max_params_per_tool"):
            scanner.max_params_per_tool = max_params_per_tool
        scanner.seeds = seed_store

    result = ScanResult(
        scan_id=str(uuid.uuid4())[:8],
        target=target,
        transport=transport,
        server_profile=profile,
    )

    if client is not None and check_reachability and profile.tools:
        result.reachability = await probe_reachability(profile, client, seed_store)
        _print_reachability_table(result.reachability)
        if seed_store.config.setup:
            await run_setup(client, seed_store)

    scanner_client: Any = client
    if (
        client is not None
        and seed_store.config.setup_scope == "per_tool"
        and seed_store.config.setup
    ):
        scanner_client = StatefulClient(client, seed_store)

    print_section("Running Scanners", "⚡")

    with get_progress() as progress:
        task = progress.add_task("Scanning...", total=len(scanners))

        for scanner in scanners:
            progress.update(task, description=f"[cyan]{scanner.name}[/cyan]")

            try:
                findings = await scanner.scan(scan_profile, scanner_client)
                result.findings.extend(findings)
                result.scanners_run.append(scanner.name)
            except Exception as e:
                error_msg = f"Scanner '{scanner.name}' failed: {e}"
                result.errors.append(error_msg)
                console.print(f"  [warning]⚠ {error_msg}[/warning]")

            progress.advance(task)

        # Phase 5: Run MCP-specific protocol scanners (fast, no network needed)
        try:
            from mcpsec.scanners.annotation_integrity import scan_annotations
            from mcpsec.scanners.description_injection import scan_descriptions

            # These are instant, so we just run them
            result.findings.extend(scan_descriptions(scan_profile.tools))
            result.findings.extend(scan_annotations(scan_profile.tools))

            result.scanners_run.append("description-injection")
            result.scanners_run.append("annotation-integrity")

        except Exception as e:
            console.print(f"  [warning]⚠ Protocol scanners failed: {e}[/warning]")

    # ── Stdout protocol corruption finding (deduplicated per server) ───────
    if client is not None:
        get_corruption = getattr(client, "get_stdout_corruption", None)
        if callable(get_corruption) and not inspect.iscoroutinefunction(get_corruption):
            corruption = get_corruption()
            if (
                isinstance(corruption, tuple)
                and len(corruption) == 2
                and isinstance(corruption[0], str)
                and isinstance(corruption[1], str)
                and corruption[1]
            ):
                corrupt_tool, raw_captured = corruption
                escaped = _escape_control_chars(raw_captured, max_bytes=120)
                result.findings.append(
                    create_finding(
                        severity=Severity.MEDIUM,
                        confidence="suspected",
                        scanner="stdio-relay",
                        title="Tool output corrupts the stdio JSON-RPC stream",
                        tool_name=corrupt_tool,
                        evidence=f"tool={corrupt_tool}; captured={escaped}",
                        description=(
                            "A compliant MCP client drops the corrupted frame, so the tool call "
                            "fails or hangs. Output a tool writes to stdout, including from child "
                            "processes, can break the client connection."
                        ),
                        detail=f"Tool '{corrupt_tool}' emitted out-of-band stdout: {escaped}",
                    )
                )

    # ── Deduplicate ────────────────────────────────────────────────────────
    unique_findings = {}
    for f in result.findings:
        # Key: Tool + Type of vulnerability (from title/scanner)
        # Using a fuzzy key to consolidate multiple "missing annotation" warnings
        simple_title = f.title.lower()
        if "missing" in simple_title and "annotation" in simple_title:
            simple_title = "missing annotations"

        key = (f.tool_name, simple_title)
        if key not in unique_findings:
            unique_findings[key] = f
        else:
            # Keep the one with higher severity or more detail
            existing = unique_findings[key]
            if len(f.description) > len(existing.description):
                unique_findings[key] = f

    result.findings = list(unique_findings.values())

    # ── Print findings ────────────────────────────────────────────────────
    if result.findings:
        print_section("Findings", "🔍")
        severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        sorted_findings = sorted(
            result.findings, key=lambda f: severity_order.get(f.severity.value, 5)
        )
        for finding in sorted_findings:
            print_finding(
                severity=finding.severity.value,
                scanner=finding.scanner,
                tool_name=finding.tool_name,
                title=finding.title,
                detail=finding.detail[:200] if finding.detail else "",
            )

    # ── Print summary ─────────────────────────────────────────────────────
    print_section("Summary", "📊")
    print_summary(
        total=result.total_count,
        critical=result.critical_count,
        high=result.high_count,
        medium=result.medium_count,
        low=result.low_count,
        info=result.info_count,
    )

    result.mark_complete()
    return result

