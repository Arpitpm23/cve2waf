from __future__ import annotations

from pathlib import Path

from cve2waf import prompts

PACKAGE_DIR = Path(__file__).resolve().parents[1] / "cve2waf"


def test_reference_is_original_and_contains_core_v2_guidance():
    reference = prompts.load_reference()
    assert "ModSecurity v2.x" in reference
    assert "deny,status:406" in reference
    assert "SecRule" in reference


def test_bundled_reference_is_self_contained():
    reference = prompts.load_reference()
    for line in reference.splitlines():
        directive = line.strip().lower()
        assert not directive.startswith(
            ("include", "secruleinclude", "secremote", "secmarker")
        ), f"reference pulls in external rule content: {line}"


def test_repository_ships_no_external_rule_files():
    rule_files = [
        path
        for path in PACKAGE_DIR.rglob("*")
        if path.is_file() and path.suffix.lower() in {".conf", ".rules", ".data"}
    ]
    assert rule_files == []


def test_rule_prompt_enforces_project_rule_conventions():
    assert "deny,status:406" in prompts.RULE_SYSTEM
    assert "one physical line" in prompts.RULE_SYSTEM.lower()
    assert "benign_samples" in prompts.RULE_SYSTEM
    assert "attack_samples" in prompts.RULE_SYSTEM


def test_mitigability_prompt_rejects_logic_bugs():
    text = prompts.MITIGABILITY_SYSTEM.lower()
    assert "idor" in text
    assert "mitigable=false" in text
    assert "resource-exhaustion" in text
