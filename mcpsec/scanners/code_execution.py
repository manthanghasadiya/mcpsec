"""
Code Execution Scanner — detects arbitrary code execution vulnerabilities in MCP tools.
Specifically targets eval(), exec(), and compile() sinks using computed arithmetic canaries.
"""

import asyncio
import inspect
import json
import logging
import re
import secrets
from typing import Any

from mcpsec.client.mcp_client import MCPSecClient
from mcpsec.models import Finding, ServerProfile, Severity
from mcpsec.scanners.base import BaseScanner

logger = logging.getLogger(__name__)

RELEVANT_KEYWORDS = [
    "eval",
    "expression",
    "code",
    "transform",
    "calculate",
    "formula",
    "logic",
    "script",
    "compute",
    "math",
    "process",
    "data",
]

# Non-arithmetic code execution payloads
PAYLOADS = [
    "__import__('os').system('id')",
    "__import__('os').popen('id').read()",
    "[ ().__class__.__base__.__subclasses__()[i] for i in range(len(().__class__.__base__.__subclasses__())) ]",
    "getattr(__import__('os'), 'system')('id')",
    'eval(\'__import__("os").system("id")\')',
    "__import__('subprocess').check_output(['id'])",
]

SUCCESS_INDICATORS = {
    "system": [
        r"uid=\d+",
        r"gid=\d+",
        r"groups=\d+",
        r"NT AUTHORITY",
        r"BUILTIN",
        r"<class '",
        r"__main__",
    ],
}


class CodeExecutionScanner(BaseScanner):
    name = "code-execution"
    description = "Detect arbitrary code execution via eval(), exec(), or logic-based injection"

    async def scan(
        self, profile: ServerProfile, client: MCPSecClient | None = None
    ) -> list[Finding]:
        findings: list[Finding] = []
        if not client:
            return findings

        sc_fn = getattr(client, "side_channel_since", None)
        mark_fn = getattr(client, "side_channel_mark", None)
        if not (
            callable(sc_fn)
            and callable(mark_fn)
            and not inspect.iscoroutinefunction(sc_fn)
            and not inspect.iscoroutinefunction(mark_fn)
        ):
            sc_fn = None
            mark_fn = None

        for tool in profile.tools:
            from mcpsec.scanners.param_selection import candidate_injectable_params

            params = candidate_injectable_params(
                tool, max_params=getattr(self, "max_params_per_tool", 25)
            )
            if not params:
                continue

            for param in params:
                found_vuln = False

                # 1. Computed arithmetic canary pass
                math_templates = [
                    lambda a, b: f"{a}*{b}",
                    lambda a, b: f"int('{a}')*int('{b}')",
                ]

                for tmpl in math_templates:
                    if found_vuln:
                        break
                    try:
                        while True:
                            a = secrets.randbelow(90000) + 10000
                            b = secrets.randbelow(90000) + 10000
                            proof = str(a * b)
                            payload = tmpl(a, b)
                            call_args = self._get_dummy_args(tool, param, payload)
                            serialized_args = json.dumps(call_args)
                            if proof not in serialized_args:
                                break

                        assert proof not in serialized_args
                        proof_re = re.compile(rf"(?<!\d){re.escape(proof)}(?!\d)")

                        call_mark = mark_fn() if mark_fn is not None else None
                        if not isinstance(call_mark, int) or isinstance(call_mark, bool):
                            call_mark = None

                        text = ""
                        timed_out = False
                        is_safe = False
                        try:
                            result = await client.call_tool(tool.name, call_args)
                            text = self._extract_text(result)
                            from mcpsec.scanners.response_classifier import Verdict, classify_response

                            is_safe = classify_response(text, result) == Verdict.SAFE
                        except TimeoutError:
                            timed_out = True

                        hit_source = ""
                        if not is_safe and not timed_out and proof in text and proof not in serialized_args:
                            hit_source = "proof observed in tool reply"
                        elif sc_fn is not None and call_mark is not None:
                            sc_text = (
                                await asyncio.to_thread(sc_fn, call_mark, 1.5)
                                if timed_out
                                else sc_fn(call_mark, 0.0)
                            )
                            if isinstance(sc_text, str) and proof_re.search(sc_text):
                                hit_source = (
                                    "proof observed on server stdout outside the JSON-RPC frame"
                                )

                        if hit_source:
                            if "server stdout" in hit_source:
                                # Enforce baseline absence and second independent canary for side-channel hits.
                                base_args = self._get_dummy_args(tool, param, "test")
                                base_mark = mark_fn() if mark_fn is not None else None
                                if not isinstance(base_mark, int) or isinstance(base_mark, bool):
                                    base_mark = None
                                base_has_proof = False
                                try:
                                    base_res = await client.call_tool(tool.name, base_args)
                                    if proof_re.search(self._extract_text(base_res)):
                                        base_has_proof = True
                                except Exception:
                                    pass
                                if not base_has_proof and sc_fn is not None and base_mark is not None:
                                    base_sc = await asyncio.to_thread(sc_fn, base_mark, 0.2)
                                    if isinstance(base_sc, str) and proof_re.search(base_sc):
                                        base_has_proof = True
                                if base_has_proof:
                                    continue

                                a2 = secrets.randbelow(90000) + 10000
                                b2 = secrets.randbelow(90000) + 10000
                                proof2 = str(a2 * b2)
                                proof2_re = re.compile(rf"(?<!\d){re.escape(proof2)}(?!\d)")
                                args2 = self._get_dummy_args(tool, param, tmpl(a2, b2))
                                m2 = mark_fn() if mark_fn is not None else None
                                if not isinstance(m2, int) or isinstance(m2, bool):
                                    m2 = None
                                text2 = ""
                                timed_out2 = False
                                try:
                                    res2 = await client.call_tool(tool.name, args2)
                                    text2 = self._extract_text(res2)
                                except TimeoutError:
                                    timed_out2 = True
                                verified2 = bool(proof2_re.search(text2))
                                if not verified2 and sc_fn is not None and m2 is not None:
                                    sc2 = await asyncio.to_thread(
                                        sc_fn, m2, 1.5 if timed_out2 else 0.2
                                    )
                                    verified2 = isinstance(sc2, str) and bool(proof2_re.search(sc2))
                                if not verified2:
                                    continue

                            findings.append(
                                self.create_finding(
                                    severity=Severity.CRITICAL,
                                    tool_name=tool.name,
                                    parameter=param,
                                    title=f"Code Execution in '{param}'",
                                    description=f"Tool '{tool.name}' appears to evaluate the '{param}' parameter as code.",
                                    detail=f"Payload: {payload}\nResponse: {text[:300]}",
                                    evidence=f"arithmetic payload {a}*{b} evaluated to {proof} ({hit_source})",
                                    confidence="confirmed",
                                    remediation="Never use eval(), exec(), or compile() on user input. Use safe alternatives or strict allowlists.",
                                    cwe="CWE-94",
                                )
                            )
                            found_vuln = True
                            break
                    except Exception as e:
                        logger.debug(f"Error testing {tool.name}/{param}: {e}")

                # 2. System command & object leak payloads (with reflection guard)
                if not found_vuln:
                    for payload in PAYLOADS:
                        if found_vuln:
                            break
                        try:
                            call_args = self._get_dummy_args(tool, param, payload)
                            serialized_args = json.dumps(call_args)

                            result = await client.call_tool(tool.name, call_args)
                            text = self._extract_text(result)
                            from mcpsec.scanners.response_classifier import Verdict, classify_response

                            if classify_response(text, result) == Verdict.SAFE:
                                continue

                            evidence = ""
                            confidence = ""
                            severity = Severity.HIGH

                            for pattern in SUCCESS_INDICATORS["system"]:
                                m = re.search(pattern, text, re.IGNORECASE)
                                if m:
                                    matched_str = m.group()
                                    if matched_str in serialized_args:
                                        # Reflection guard: matched text is merely echoing the sent arguments
                                        continue
                                    evidence = f"Code execution output detected: {matched_str}"
                                    if re.search(r"uid=\d+", matched_str, re.IGNORECASE):
                                        confidence = "confirmed"
                                        severity = Severity.CRITICAL
                                    else:
                                        confidence = "suspected"
                                        severity = Severity.HIGH
                                    break

                            if evidence:
                                findings.append(
                                    self.create_finding(
                                        severity=severity,
                                        tool_name=tool.name,
                                        parameter=param,
                                        title=f"Code Execution in '{param}'",
                                        description=f"Tool '{tool.name}' appears to evaluate the '{param}' parameter as code.",
                                        detail=f"Payload: {payload}\nResponse: {text[:300]}",
                                        evidence=evidence,
                                        confidence=confidence,
                                        remediation="Never use eval(), exec(), or compile() on user input. Use safe alternatives or strict allowlists.",
                                        cwe="CWE-94",
                                    )
                                )
                                found_vuln = True
                        except Exception as e:
                            logger.debug(f"Error testing {tool.name}/{param}: {e}")

        return findings

    def _extract_text(self, result: Any) -> str:
        text = ""
        if hasattr(result, "content"):
            for block in result.content:
                if hasattr(block, "text"):
                    text += block.text
        return text
