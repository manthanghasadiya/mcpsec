"""
Template Injection Scanner — detects Server-Side Template Injection (SSTI) and format string vulnerabilities.
Targets Python format strings, Jinja2, Mako, etc. using computed arithmetic canaries.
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
    "template",
    "format",
    "report",
    "render",
    "generate",
    "string",
    "text",
    "content",
    "summary",
    "style",
    "params",
    "metadata",
]

# Non-arithmetic template payloads (object inspection & environment leaks)
PAYLOADS = [
    "{self}",
    "{__class__}",
    "{{self.__class__}}",
    "{{config}}",
    "{{request}}",
    "{0.__class__}",
    "{{[].__class__.__base__.__subclasses__()}}",
]


class TemplateInjectionScanner(BaseScanner):
    name = "template-injection"
    description = "Detect Server-Side Template Injection (SSTI) and format string vulnerabilities"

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

                # 1. Computed arithmetic canary pass across template wrappers
                canary_templates = [
                    lambda a, b: "{" + f"{a}*{b}" + "}",
                    lambda a, b: "{{" + f"{a}*{b}" + "}}",
                    lambda a, b: "#{" + f"{a}*{b}" + "}",
                    lambda a, b: "${" + f"{a}*{b}" + "}",
                    lambda a, b: "<%= " + f"{a}*{b}" + " %>",
                ]

                for tmpl in canary_templates:
                    if found_vuln:
                        break
                    try:
                        while True:
                            a = secrets.randbelow(90000) + 10000
                            b = secrets.randbelow(90000) + 10000
                            proof = str(a * b)
                            payload = tmpl(a, b)
                            call_args = self._get_dummy_args(tool, param, payload)
                            if tool.parameters.get(param) == "object":
                                call_args[param] = {
                                    "value": payload,
                                    "name": payload,
                                    "text": payload,
                                    "date": payload,
                                }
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
                                p2 = tmpl(a2, b2)
                                args2 = self._get_dummy_args(tool, param, p2)
                                if tool.parameters.get(param) == "object":
                                    args2[param] = {
                                        "value": p2,
                                        "name": p2,
                                        "text": p2,
                                        "date": p2,
                                    }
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
                                    severity=Severity.HIGH,
                                    tool_name=tool.name,
                                    parameter=param,
                                    title=f"Template Injection in '{param}'",
                                    description=f"Tool '{tool.name}' is vulnerable to template injection via '{param}'.",
                                    detail=f"Payload: {payload}\nResponse: {text[:300]}",
                                    evidence=f"Template payload '{payload}' evaluated to '{proof}' ({hit_source})",
                                    confidence="confirmed",
                                    remediation="Avoid passing untrusted input directly into template engines or format strings. Use parameterized templates.",
                                    cwe="CWE-1336",
                                )
                            )
                            found_vuln = True
                            break
                    except Exception as e:
                        logger.debug(f"Error testing {tool.name}/{param}: {e}")

                # 2. Object & internal leak payloads (with reflection guard)
                if not found_vuln:
                    for payload in PAYLOADS:
                        if found_vuln:
                            break
                        try:
                            call_args = self._get_dummy_args(tool, param, payload)
                            if tool.parameters.get(param) == "object":
                                call_args[param] = {
                                    "value": payload,
                                    "name": payload,
                                    "text": payload,
                                    "date": payload,
                                }
                            serialized_args = json.dumps(call_args)

                            result = await client.call_tool(tool.name, call_args)
                            text = self._extract_text(result)
                            from mcpsec.scanners.response_classifier import Verdict, classify_response

                            if classify_response(text, result) == Verdict.SAFE:
                                continue

                            evidence = ""
                            confidence = ""

                            # Python class references (with reflection guard)
                            if "<class '" in text:
                                if "<class '" not in serialized_args:
                                    evidence = f"Template payload '{payload}' leaked internal class information"
                                    confidence = "confirmed"
                            elif "__main__" in text:
                                if "__main__" not in serialized_args:
                                    evidence = f"Template payload '{payload}' leaked module reference"
                                    confidence = "suspected"

                            # Object-based leaks (with reflection guard)
                            elif "{'accessKeyId'" in text or "'DATABASE_URL'" in text:
                                if (
                                    "{'accessKeyId'" not in serialized_args
                                    and "'DATABASE_URL'" not in serialized_args
                                ):
                                    evidence = f"Template payload '{payload}' leaked configuration data"
                                    confidence = "suspected"

                            if evidence:
                                findings.append(
                                    self.create_finding(
                                        severity=Severity.HIGH,
                                        tool_name=tool.name,
                                        parameter=param,
                                        title=f"Template Injection in '{param}'",
                                        description=f"Tool '{tool.name}' is vulnerable to template injection via '{param}'.",
                                        detail=f"Payload: {payload}\nResponse: {text[:300]}",
                                        evidence=evidence,
                                        confidence=confidence,
                                        remediation="Avoid passing untrusted input directly into template engines or format strings. Use parameterized templates.",
                                        cwe="CWE-1336",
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
