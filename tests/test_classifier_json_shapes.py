"""Tests that classify_response handles arbitrary JSON error shapes without crashing."""

from __future__ import annotations

from mcpsec.scanners.response_classifier import Verdict, classify_response


def test_string_error_returns_none():
    assert classify_response('{"error": "invalid session"}') == Verdict.NONE


def test_null_error_returns_none():
    assert classify_response('{"error": null, "result": [1]}') == Verdict.NONE


def test_list_and_number_error_return_none():
    assert classify_response('{"error": ["a", "b"]}') == Verdict.NONE
    assert classify_response('{"error": 5}') == Verdict.NONE


def test_jsonrpc_invalid_params_dict_still_safe():
    assert classify_response('{"error": {"code": -32602, "message": "x"}}') == Verdict.SAFE


def test_structural_proof_inside_string_error_confirmed():
    assert classify_response('{"error": "uid=0(root) gid=0(root)"}') == Verdict.CONFIRMED


def test_embedded_string_error_json_does_not_raise():
    assert classify_response('prefix {"error": "x"} suffix') == Verdict.NONE
