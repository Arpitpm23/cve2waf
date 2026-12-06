from __future__ import annotations

import json

from cve2waf.evidence import EvidenceItem
from cve2waf.reporting import build_report, write_artifacts
from cve2waf.rule_tools import run_self_test


def make_result(rule_text="SecRule ARGS \"@rx attack\" \"id:79300,phase:2,deny,status:406\""):
    self_test = run_self_test(
        rule_text, attack_samples=["attack"], benign_samples=["hello"]
    ).public()
    return {
        "run_id": "20260101T000000Z-CVE-2024-0000-abcdef",
        "cve": "CVE-2024-0000",
        "outcome": "rule",
        "outcome_label": "Proposed ModSecurity rule",
        "summary": "Generated a tested rule.",
        "rule": rule_text,
        "rule_id": 79300,
        "poc_brief": "- Product: example",
        "discriminator": "the marker 'attack'",
        "residual_fp_risk": "none identified",
        "self_test": self_test,
        "review_required": False,
        "probe": None,
        "mitigability": {
            "mitigable": True,
            "vuln_class": "command injection",
            "reason": "the marker is attacker-specific",
            "discriminator_hint": "attack",
            "residual_risk": "none",
        },
        "evidence": [],
        "evidence_counts": {"NVD": 1},
        "evidence_errors": [],
        "usage": {
            "stages": [
                {
                    "stage": "Rule generation",
                    "provider": "openrouter",
                    "model": "test/model",
                    "prompt_tokens": 100,
                    "completion_tokens": 50,
                    "total_tokens": 150,
                    "cost_usd": 0.0001,
                }
            ],
            "totals": {
                "prompt_tokens": 100,
                "completion_tokens": 50,
                "total_tokens": 150,
                "cost_usd": 0.0001,
                "calls": 1,
            },
        },
        "provider": "openrouter",
        "model": "test/model",
        "test_site": None,
        "started_at": "2026-01-01T00:00:00+00:00",
        "finished_at": "2026-01-01T00:01:00+00:00",
    }


def make_evidence():
    return [
        EvidenceItem(
            source="NVD",
            title="NVD record: CVE-2024-0000",
            url="https://nvd.nist.gov/vuln/detail/CVE-2024-0000",
            kind="cve_metadata",
            content="Description: example vulnerability.",
        )
    ]


def test_report_contains_rule_and_rollout_guidance():
    report = build_report(make_result(), make_evidence())
    assert "CVE2WAF Report" in report
    assert "Proposed ModSecurity rule" in report
    assert "DetectionOnly" in report
    assert "NVD" in report
    assert "attack" in report


def test_write_artifacts_produces_expected_files(tmp_path):
    result = make_result()
    files = write_artifacts(tmp_path, result=result, evidence=make_evidence())
    for name in ("report.md", "evidence.txt", "rule.conf", "result.json", "meta.json"):
        assert (tmp_path / name).is_file()
        assert name in files.values()

    rule_file = (tmp_path / "rule.conf").read_text(encoding="utf-8")
    assert rule_file.strip() == result["rule"]
    stored = json.loads((tmp_path / "result.json").read_text(encoding="utf-8"))
    assert stored["rule_id"] == 79300
    assert "report_markdown" not in stored
    meta = json.loads((tmp_path / "meta.json").read_text(encoding="utf-8"))
    assert meta["cve"] == "CVE-2024-0000"
    assert meta["tokens"] == 150


def test_report_without_rule_states_no_rule_was_generated():
    result = make_result()
    result.update(
        {
            "outcome": "not_mitigable",
            "outcome_label": "Not WAF-mitigable — no rule generated",
            "rule": "",
            "self_test": None,
            "mitigability": {
                "mitigable": False,
                "vuln_class": "IDOR",
                "reason": "requests are structurally identical",
                "residual_risk": "application fix required",
            },
        }
    )
    report = build_report(result, [])
    assert "No rule was generated" in report
    assert "IDOR" in report
