"""
Base scanner interface - all scanners inherit from this.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any

from mcpsec.client.mcp_client import MCPSecClient
from mcpsec.models import Finding, ServerProfile, ToolInfo, create_finding
from mcpsec.seeds import SeedStore


def _schema_parts(tool: ToolInfo) -> tuple[list[str], dict[str, Any]]:
    """Extract (required, properties) from a tool's raw JSON schema."""
    schema = tool.raw_schema or {}
    if isinstance(schema, dict) and isinstance(schema.get("inputSchema"), dict):
        schema = schema["inputSchema"]
    if not isinstance(schema, dict):
        return [], {}
    required = schema.get("required", [])
    if not isinstance(required, list):
        required = []
    props = schema.get("properties", {})
    if not isinstance(props, dict):
        props = {}
    return required, props


def _resolve_param_type(p_def: Any, tool_param: Any) -> str:
    """Resolve a JSON Schema parameter type string, handling list unions."""
    raw_type = None
    if isinstance(p_def, dict):
        raw_type = p_def.get("type")
    if raw_type is None:
        if isinstance(tool_param, str):
            raw_type = tool_param
        elif isinstance(tool_param, dict):
            raw_type = tool_param.get("type")

    if isinstance(raw_type, list):
        non_null = [t for t in raw_type if isinstance(t, str) and t != "null"]
        raw_type = non_null[0] if non_null else "string"

    return raw_type if isinstance(raw_type, str) and raw_type else "string"


def _type_fallback(p_type: str, string_default: str = "mcpsec_test") -> Any:
    if p_type == "string":
        return string_default
    if p_type in ("integer", "number"):
        return 1
    if p_type == "boolean":
        return False
    if p_type == "object":
        return {}
    if p_type == "array":
        return []
    return string_default


def _resolve_single_param(
    tool: ToolInfo,
    param_name: str,
    p_def: dict[str, Any],
    seeds: SeedStore | None,
    string_default: str = "mcpsec_test",
) -> Any:
    """Resolve one parameter using the strict seed and schema precedence order."""
    if seeds is not None:
        found, seeded = seeds.resolve(tool.name, param_name)
        if found:
            return seeded

    if isinstance(p_def, dict):
        if "default" in p_def:
            return p_def["default"]
        examples = p_def.get("examples")
        if isinstance(examples, list) and examples:
            return examples[0]
        enum_vals = p_def.get("enum")
        if isinstance(enum_vals, list) and enum_vals:
            return enum_vals[0]

    p_type = _resolve_param_type(p_def, tool.parameters.get(param_name))
    return _type_fallback(p_type, string_default=string_default)


def benign_value_for_param(
    tool: ToolInfo,
    param_name: str,
    seeds: SeedStore | None = None,
    string_default: str = "test",
) -> Any:
    """Resolve a benign value for probing a tool's target parameter."""
    _, props = _schema_parts(tool)
    p_def = props.get(param_name, {})
    return _resolve_single_param(
        tool, param_name, p_def if isinstance(p_def, dict) else {}, seeds, string_default
    )


def build_dummy_args(
    tool: ToolInfo,
    target_param: str,
    payload: Any,
    seeds: SeedStore | None = None,
) -> dict[str, Any]:
    """Build tool call arguments with payload on target_param and resolved sibling values.

    Resolution order for every parameter except target_param:
    1. per-tool seed (tools.<name>.args)
    2. value captured by setup
    3. global default by param name (defaults)
    4. schema default, then examples[0], then enum[0]
    5. type fallback ("mcpsec_test", 1, False, {}, [])

    Required parameters are always filled. Optional parameters are filled when
    seeded at levels 1-3. target_param always receives payload.
    """
    required, props = _schema_parts(tool)
    args: dict[str, Any] = {}

    params_to_fill: list[str] = []
    for req_param in required:
        if req_param != target_param and req_param not in params_to_fill:
            params_to_fill.append(req_param)

    if seeds is not None:
        optional_candidates: list[str] = []
        for p in (
            list(props.keys())
            + list((tool.parameters or {}).keys())
            + seeds.explicit_tool_params(tool.name)
        ):
            if p != target_param and p not in params_to_fill and p not in optional_candidates:
                optional_candidates.append(p)
        for opt_param in optional_candidates:
            has_seed, _ = seeds.resolve(tool.name, opt_param)
            if has_seed:
                params_to_fill.append(opt_param)

    for p_name in params_to_fill:
        p_def = props.get(p_name, {})
        args[p_name] = _resolve_single_param(
            tool, p_name, p_def if isinstance(p_def, dict) else {}, seeds
        )

    if target_param:
        args[target_param] = payload

    return args


class BaseScanner(ABC):
    """Abstract base class for all mcpsec scanners."""

    name: str = "base"
    description: str = "Base scanner"
    max_params_per_tool: int = 25
    seeds: SeedStore | None = None

    def create_finding(self, **kwargs) -> Finding:
        """Create a finding defaulted to this scanner's name adhering to the evidence model."""
        if "scanner" not in kwargs:
            kwargs["scanner"] = self.name
        return create_finding(**kwargs)

    @abstractmethod
    async def scan(
        self, profile: ServerProfile, client: MCPSecClient | None = None
    ) -> list[Finding]:
        """
        Run the scanner against a server profile.

        Args:
            profile: The enumerated server profile (tools, resources, prompts)
            client: Optional live MCP client for dynamic testing

        Returns:
            List of findings
        """
        ...

    def __repr__(self) -> str:
        return f"<Scanner:{self.name}>"

    def _get_dummy_args(
        self, tool: ToolInfo, target_param: str, payload: Any
    ) -> dict[str, Any]:
        """
        Generate a dictionary of arguments for a tool call, including the target payload
        and resolved values for sibling required and seeded optional parameters.
        """
        return build_dummy_args(tool, target_param, payload, seeds=self.seeds)

