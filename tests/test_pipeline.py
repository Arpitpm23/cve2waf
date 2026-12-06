from __future__ import annotations

import json

from cve2waf.pipeline import _derive_attack_samples, _rule_targets
from cve2waf.probe import ProbeOutcome


def make_probe() -> ProbeOutcome:
    attack = {
        "method": "POST",
        "path": "/upload?next=/home",
        "headers": {
            "Content-Type": "application/json",
            "X-Canary": "CVE2WAF_CANARY",
        },
        "body": json.dumps({"name": "CVE2WAF_CANARY{{7*7}}", "other": "hello"}),
    }
    return ProbeOutcome(
        test_site="https://example.test",
        request_spec={
            "attack_request": attack,
            "baseline_request": {"method": "GET", "path": "/upload", "headers": {}, "body": ""},
            "what_it_tests": "canary",
            "risk_notes": "",
        },
        baseline_result={"ok": True, "status_code": 200},
        attack_result={"ok": True, "status_code": 200},
        verdict="succeeded",
        verdict_reason="status 200",
    )


BODY_RULE = (
    'SecRule REQUEST_FILENAME "@rx ^/upload$" '
    '"id:79300,phase:2,t:none,deny,status:406,msg:\'x\',chain"\n'
    'SecRule ARGS:name "@rx \\{\\{7\\*7\\}\\}" "t:none,t:urlDecodeUni,t:lowercase,capture"'
)

HEADER_RULE = (
    'SecRule REQUEST_HEADERS:X-Canary "@rx ^CVE2WAF_" '
    '"id:79301,phase:2,t:none,deny,status:406,msg:\'x\'"'
)

PATH_RULE = (
    'SecRule REQUEST_FILENAME "@rx \\.\\./" '
    '"id:79302,phase:2,t:none,t:normalizePath,deny,status:406,msg:\'x\'"'
)


def test_rule_targets_ignore_scope_links_when_a_payload_rule_exists():
    assert _rule_targets(BODY_RULE) == {"ARGS:NAME"}
    assert _rule_targets(HEADER_RULE) == {"REQUEST_HEADERS:X-CANARY"}
    assert _rule_targets(PATH_RULE) == {"REQUEST_FILENAME"}


def test_body_rule_gets_payload_values_but_not_request_headers_or_path():
    samples = _derive_attack_samples(
        {"attack_samples": ["{{7*7}}"]}, make_probe(), BODY_RULE
    )
    assert "{{7*7}}" in samples
    assert "CVE2WAF_CANARY{{7*7}}" in samples
    assert "hello" not in samples
    assert "application/json" not in samples
    assert "CVE2WAF_CANARY" not in samples
    assert "/upload" not in samples


def test_header_rule_gets_only_the_targeted_header_value():
    samples = _derive_attack_samples({"attack_samples": []}, make_probe(), HEADER_RULE)
    assert "CVE2WAF_CANARY" in samples
    assert "application/json" not in samples


def test_path_only_rule_gets_the_probe_path_without_the_query():
    samples = _derive_attack_samples({"attack_samples": []}, make_probe(), PATH_RULE)
    assert "/upload" in samples
    assert "CVE2WAF_CANARY{{7*7}}" not in samples


def test_samples_are_bounded_and_deduplicated():
    samples = _derive_attack_samples(
        {"attack_samples": ["{{7*7}}", "{{7*7}}"]}, make_probe(), BODY_RULE
    )
    assert len(samples) == len(set(samples))
    assert len(samples) <= 10
