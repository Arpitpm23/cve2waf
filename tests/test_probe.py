from __future__ import annotations

import pytest

from cve2waf.probe import (
    ProbeOutcome,
    ProbeSpecError,
    classify_probe,
    compile_execution_report,
    run_probe,
    validate_request_spec,
)


def make_spec():
    return {
        "attack_request": {
            "method": "post",
            "path": "/api/upload?x=1",
            "headers": {
                "Content-Type": "application/json",
                "Host": "evil.example.com",
                "Content-Length": "999",
                "X-Test": "yes",
            },
            "body": '{"name":"CVE2WAF_CANARY"}',
        },
        "baseline_request": {
            "method": "GET",
            "path": "/api/upload",
            "headers": {"Accept": "application/json"},
            "body": "",
        },
        "what_it_tests": "canary",
        "risk_notes": "no auth",
    }


def test_request_spec_is_normalised_and_dangerous_headers_are_dropped():
    cleaned = validate_request_spec(make_spec())
    attack = cleaned["attack_request"]
    assert attack["method"] == "POST"
    assert "Host" not in attack["headers"]
    assert "Content-Length" not in attack["headers"]
    assert attack["headers"]["X-Test"] == "yes"
    assert cleaned["baseline_request"]["method"] == "GET"


@pytest.mark.parametrize(
    "spec",
    [
        {"attack_request": {"method": "GET", "path": "https://evil.example.com/"}},
        {"attack_request": {"method": "TRACE", "path": "/"}},
        {"attack_request": {"method": "GET", "path": "/ok\r\nHost: evil"}},
        {"attack_request": {"method": "GET", "path": "/", "headers": {"X-Test": "a\r\nInjected: b"}}},
        {"attack_request": {"method": "GET", "path": "/", "headers": {"Bad Name": "x"}}},
        {},
    ],
)
def test_invalid_request_specs_are_rejected(spec):
    with pytest.raises(ProbeSpecError):
        validate_request_spec(spec)


def _result(status=200, body="ok", ok=True, headers=None):
    return {
        "ok": ok,
        "url": "https://example.test/",
        "method": "GET",
        "status_code": status,
        "response_headers": headers or {},
        "body_snippet": body,
        "error": None if ok else "connection refused",
    }


def test_attack_that_is_not_blocked_means_coverage_is_absent():
    verdict, reason, baseline_blocked = classify_probe(_result(200), _result(200))
    assert verdict == "succeeded"
    assert "no block indicators" in reason
    assert baseline_blocked is False


def test_attack_blocked_with_a_clean_baseline_means_coverage_exists():
    verdict, reason, baseline_blocked = classify_probe(_result(403), _result(200))
    assert verdict == "blocked"
    assert "403" in reason
    assert baseline_blocked is False


def test_blocked_baseline_makes_the_result_inconclusive():
    verdict, reason, baseline_blocked = classify_probe(_result(403), _result(403))
    assert verdict == "inconclusive"
    assert "baseline was also blocked" in reason
    assert baseline_blocked is True


def test_missing_baseline_makes_a_block_inconclusive():
    verdict, reason, _ = classify_probe(_result(403), None)
    assert verdict == "inconclusive"
    assert "no benign baseline" in reason


def test_failed_baseline_makes_a_block_inconclusive():
    verdict, reason, _ = classify_probe(_result(403), _result(ok=False))
    assert verdict == "inconclusive"
    assert "baseline request failed" in reason


def test_block_marker_detects_coverage_with_a_200_status():
    verdict, _, _ = classify_probe(
        _result(200, "Access Denied by the edge appliance"), _result(200)
    )
    assert verdict == "blocked"


def test_failed_attack_is_an_error_not_a_bypass():
    verdict, reason, _ = classify_probe(_result(ok=False), None)
    assert verdict == "error"
    assert "connection refused" in reason


def test_public_probe_masks_request_and_response_credentials():
    outcome = ProbeOutcome(
        test_site="https://example.test",
        request_spec={
            "attack_request": {
                "method": "POST",
                "path": "/api",
                "headers": {
                    "Authorization": "Bearer target-secret",
                    "Cookie": "session=abc",
                    "Content-Type": "application/json",
                },
                "body": "{}",
            },
            "what_it_tests": "auth regression",
            "risk_notes": "",
        },
        baseline_result=_result(200, headers={"Set-Cookie": "session=abc"}),
        attack_result=_result(403, headers={"Set-Cookie": "session=def"}),
        verdict="blocked",
        verdict_reason="status 403",
    )
    public = outcome.public()
    headers = public["request_spec"]["attack_request"]["headers"]
    assert headers["Authorization"] == "***REDACTED***"
    assert headers["Cookie"] == "***REDACTED***"
    assert headers["Content-Type"] == "application/json"
    assert public["baseline_result"]["response_headers"]["Set-Cookie"] == "***REDACTED***"
    report = compile_execution_report("CVE-2024-0000", outcome)
    assert "target-secret" not in report
    assert "session=abc" not in report


def test_run_probe_uses_an_injected_transport(monkeypatch):
    calls = []

    def fake_execute(base_url, request_spec, timeout=20):
        calls.append(request_spec["method"])
        if request_spec["method"] == "POST":
            return _result(403)
        return _result(200)

    monkeypatch.setattr("cve2waf.probe.execute_request", fake_execute)
    outcome = run_probe(cve="CVE-2024-0000", spec=make_spec(), test_site="https://example.test")
    assert calls == ["GET", "POST"]
    assert outcome.verdict == "blocked"
    assert outcome.baseline_blocked is False
    report = compile_execution_report("CVE-2024-0000", outcome)
    assert "BLOCKED" in report
    assert "Attack request" in report
