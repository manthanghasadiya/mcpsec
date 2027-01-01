"""Seed values and setup-step runner for stateful MCP scanning."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from mcpsec.ui import console

try:
    import yaml

    HAS_YAML = True
except ImportError:
    HAS_YAML = False

_FULL_INTERP_RE = re.compile(r"^\$\{([A-Za-z0-9_.-]+)\}$")
_INLINE_INTERP_RE = re.compile(r"\$\{([A-Za-z0-9_.-]+)\}")


class SeedValidationError(ValueError):
    """Raised when a seed file or dictionary fails schema validation."""


class CaptureSpec(BaseModel):
    """Extracts a named value from a setup tool call's response text."""

    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    json_path: str | None = Field(default=None, alias="json")
    regex: str | None = None

    @model_validator(mode="after")
    def _validate_selector(self) -> CaptureSpec:
        has_json = bool(self.json_path)
        has_regex = bool(self.regex)
        if has_json == has_regex:
            raise ValueError(
                "Capture entry must specify exactly one of 'json' or 'regex'."
            )
        if self.regex:
            try:
                re.compile(self.regex)
            except re.error as exc:
                raise ValueError(f"Invalid capture regex {self.regex!r}: {exc}") from exc
        return self


class SetupStep(BaseModel):
    """A single setup tool call run once before scanning."""

    model_config = ConfigDict(extra="forbid")

    tool: str
    args: dict[str, Any] = Field(default_factory=dict)
    capture: dict[str, CaptureSpec] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _validate_tool_name(self) -> SetupStep:
        if not self.tool or not self.tool.strip():
            raise ValueError("Setup step 'tool' must be a non-empty string.")
        return self


class ToolSeedConfig(BaseModel):
    """Per-tool argument seeds."""

    model_config = ConfigDict(extra="forbid")

    args: dict[str, Any] = Field(default_factory=dict)


class SeedConfig(BaseModel):
    """Top-level seed file schema."""

    model_config = ConfigDict(extra="forbid")

    defaults: dict[str, Any] = Field(default_factory=dict)
    tools: dict[str, ToolSeedConfig] = Field(default_factory=dict)
    setup: list[SetupStep] = Field(default_factory=list)
    exclude: list[str] = Field(default_factory=list)
    setup_scope: Literal["scan", "per_tool"] = "scan"


def _format_validation_error(exc: ValidationError) -> str:
    """Format Pydantic validation errors into a compact readable string."""
    parts = []
    for err in exc.errors():
        loc = ".".join(str(x) for x in err.get("loc", ())) or "<root>"
        msg = err.get("msg", "invalid value")
        parts.append(f"{loc}: {msg}")
    return "; ".join(parts)


class SeedStore:
    """Runtime container holding validated seed configuration and captured values."""

    def __init__(self, config: SeedConfig | None = None) -> None:
        self.config: SeedConfig = config or SeedConfig()
        self.captured: dict[str, Any] = {}
        self.setup_completed: bool = False

    @classmethod
    def empty(cls) -> SeedStore:
        return cls(SeedConfig())

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SeedStore:
        if not isinstance(data, dict):
            raise SeedValidationError(
                f"Seed configuration must be a mapping, got {type(data).__name__}."
            )
        try:
            config = SeedConfig.model_validate(data)
        except ValidationError as exc:
            raise SeedValidationError(
                f"Invalid seed configuration: {_format_validation_error(exc)}"
            ) from exc
        return cls(config)

    @classmethod
    def from_file(cls, path: str | Path) -> SeedStore:
        seed_path = Path(path)
        if not seed_path.is_file():
            raise SeedValidationError(f"Seed file not found: {seed_path}")

        try:
            raw = seed_path.read_text(encoding="utf-8")
        except OSError as exc:
            raise SeedValidationError(f"Failed to read seed file {seed_path}: {exc}") from exc

        suffix = seed_path.suffix.lower()
        if suffix == ".json":
            try:
                data = json.loads(raw)
            except json.JSONDecodeError as exc:
                raise SeedValidationError(
                    f"Invalid JSON in seed file {seed_path}: {exc}"
                ) from exc
        else:
            if HAS_YAML:
                try:
                    data = yaml.safe_load(raw)
                except Exception as exc:
                    raise SeedValidationError(
                        f"Invalid YAML in seed file {seed_path}: {exc}"
                    ) from exc
                if data is None:
                    data = {}
            else:
                try:
                    data = json.loads(raw)
                except json.JSONDecodeError as exc:
                    raise SeedValidationError(
                        f"Seed file {seed_path} appears to be YAML, but PyYAML is not installed. "
                        "Install pyyaml (e.g. pip install pyyaml) or provide a JSON seed file."
                    ) from exc

        return cls.from_dict(data)

    def resolve(self, tool_name: str, param_name: str) -> tuple[bool, Any]:
        """Resolve a seed value with priority: per-tool > captured > global default."""
        tool_cfg = self.config.tools.get(tool_name)
        if tool_cfg is not None and param_name in tool_cfg.args:
            return True, tool_cfg.args[param_name]
        if param_name in self.captured:
            return True, self.captured[param_name]
        if param_name in self.config.defaults:
            return True, self.config.defaults[param_name]
        return False, None

    def has_explicit_tool_seed(self, tool_name: str) -> bool:
        """Return True when the seed file explicitly configures this tool."""
        return tool_name in self.config.tools

    def explicit_tool_params(self, tool_name: str) -> list[str]:
        """Return parameter names explicitly seeded for this tool."""
        tool_cfg = self.config.tools.get(tool_name)
        if tool_cfg is None:
            return []
        return list(tool_cfg.args.keys())

    def is_excluded(self, tool_name: str) -> bool:
        """Return True when the seed file excludes this tool from probing and scanning."""
        return tool_name in self.config.exclude


def load_seeds(path: str | Path) -> SeedStore:
    """Load and validate a YAML or JSON seed file."""
    return SeedStore.from_file(path)


def _extract_result_text(result: Any) -> str:
    """Extract concatenated text blocks from an MCP tool result."""
    if result is None:
        return ""
    if isinstance(result, str):
        return result
    content = getattr(result, "content", None)
    if not content:
        return ""
    texts: list[str] = []
    for block in content:
        text = getattr(block, "text", None)
        if text is not None:
            texts.append(str(text))
    return "\n".join(texts)


def _interpolate_value(val: Any, context: dict[str, Any]) -> Any:
    """Recursively substitute ${var} placeholders from context."""
    if isinstance(val, dict):
        return {k: _interpolate_value(v, context) for k, v in val.items()}
    if isinstance(val, list):
        return [_interpolate_value(item, context) for item in val]
    if isinstance(val, str):
        full = _FULL_INTERP_RE.match(val)
        if full:
            key = full.group(1)
            if key in context:
                return context[key]
        return _INLINE_INTERP_RE.sub(
            lambda m: str(context[m.group(1)]) if m.group(1) in context else m.group(0),
            val,
        )
    return val


def _extract_json_path(text: str, dotted_path: str) -> tuple[bool, Any]:
    """Extract a value from JSON text using a dotted path (supports dict keys and list indices)."""
    try:
        current: Any = json.loads(text)
    except (json.JSONDecodeError, TypeError):
        return False, None

    for segment in dotted_path.split("."):
        if isinstance(current, dict) and segment in current:
            current = current[segment]
        elif isinstance(current, list):
            try:
                idx = int(segment)
                current = current[idx]
            except (ValueError, IndexError):
                return False, None
        else:
            return False, None
    return True, current


async def run_setup(client: Any, store: SeedStore) -> list[str]:
    """Execute configured setup calls in order and populate captured seeds.

    Setup calls run against the live server and may create persistent state.
    Failures emit warnings and never abort the scan.
    """
    warnings: list[str] = []
    store.setup_completed = True

    if not store.config.setup:
        return warnings

    for idx, step in enumerate(store.config.setup, start=1):
        context = dict(store.config.defaults)
        context.update(store.captured)
        call_args = _interpolate_value(step.args, context)

        try:
            result = await client.call_tool(step.tool, call_args)
        except Exception as exc:
            msg = f"Setup step {idx} ({step.tool}) failed: {exc}"
            warnings.append(msg)
            console.print(f"  [warning]Warning: {msg}[/warning]")
            continue

        text = _extract_result_text(result)
        is_error = bool(getattr(result, "isError", False))
        if is_error:
            snippet = text.replace("\n", " ").strip()[:200]
            msg = f"Setup step {idx} ({step.tool}) returned error: {snippet}"
            warnings.append(msg)
            console.print(f"  [warning]Warning: {msg}[/warning]")
            continue

        for cap_name, spec in step.capture.items():
            if spec.json_path:
                found, value = _extract_json_path(text, spec.json_path)
                if found:
                    store.captured[cap_name] = value
                else:
                    snippet = text.replace("\n", " ").strip()[:200]
                    msg = (
                        f"Setup step {idx} ({step.tool}) failed to capture '{cap_name}' "
                        f"via json '{spec.json_path}' from response: {snippet}"
                    )
                    warnings.append(msg)
                    console.print(f"  [warning]Warning: {msg}[/warning]")
            elif spec.regex:
                match = re.search(spec.regex, text)
                if match:
                    store.captured[cap_name] = match.group(1) if match.groups() else match.group(0)
                else:
                    snippet = text.replace("\n", " ").strip()[:200]
                    msg = (
                        f"Setup step {idx} ({step.tool}) failed to capture '{cap_name}' "
                        f"via regex '{spec.regex}' from response: {snippet}"
                    )
                    warnings.append(msg)
                    console.print(f"  [warning]Warning: {msg}[/warning]")

    return warnings


class StatefulClient:
    """Client wrapper that re-runs setup when the scanner transitions to a different tool."""

    def __init__(self, client: Any, seeds: SeedStore) -> None:
        self._client = client
        self._seeds = seeds
        self._last_tool: str | None = None
        self._in_setup: bool = False
        self._stale_captured: dict[str, list[Any]] = {}

    def __getattr__(self, name: str) -> Any:
        return getattr(self._client, name)

    async def call_tool(
        self, tool_name: str, arguments: dict[str, Any], timeout: float = 30.0
    ) -> Any:
        if (
            not self._in_setup
            and self._seeds.config.setup
            and self._last_tool is not None
            and tool_name != self._last_tool
        ):
            for key, prev_val in self._seeds.captured.items():
                prior = self._stale_captured.setdefault(key, [])
                if prev_val not in prior:
                    prior.append(prev_val)
            self._in_setup = True
            try:
                await run_setup(self._client, self._seeds)
            finally:
                self._in_setup = False

        call_args = dict(arguments)
        if not self._in_setup:
            for key, fresh_val in self._seeds.captured.items():
                if key in call_args and call_args[key] in self._stale_captured.get(key, ()):
                    call_args[key] = fresh_val
            self._last_tool = tool_name

        return await self._client.call_tool(tool_name, call_args, timeout=timeout)
