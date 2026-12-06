from __future__ import annotations

from cve2waf.pipeline import ensure_rule_id
from cve2waf.rule_tools import (
    finalize_rule,
    lint_rule_structure,
    lint_regexes,
    parse_modsec_rules,
    run_self_test,
)

CHAIN_RULE = r'''SecRule REQUEST_FILENAME "@rx ^/api/(?:upload|import)$" \
  "id:79300,phase:2,t:none,t:urlDecodeUni,t:normalizePath,deny,status:406,msg:'test',chain"
  SecRule ARGS:name "@rx \{\{.*?\}\}" \
    "t:none,t:urlDecodeUni,t:lowercase,capture,logdata:'Matched: %{TX.0}'"'''


def test_finalize_joins_continuations_and_forces_status_406():
    rule = finalize_rule(CHAIN_RULE.replace("status:406", "status:403"))
    lines = rule.splitlines()
    assert len(lines) == 2
    assert not any(line.rstrip().endswith("\\") for line in lines)
    assert "status:403" not in rule
    assert lines[0].rstrip().endswith('chain"')
    # No spaces after commas in the action list.
    assert "id:79300,phase:2,t:none" in lines[0]
    # The chain link is not disruptive and must not inherit deny/status.
    assert "deny" not in lines[1]
    assert "logdata:'Matched: %{TX.0}'" in lines[1]


def test_finalize_replaces_block_with_deny_and_adds_missing_disruptive_action():
    block_rule = 'SecRule ARGS "@rx attack" "id:79301,phase:2,block,msg:\'x\'"'
    finalized = finalize_rule(block_rule)
    assert "deny,status:406" in finalized
    assert "block," not in finalized

    missing = 'SecRule ARGS "@rx attack" "id:79302,phase:2,log"'
    finalized_missing = finalize_rule(missing)
    assert "deny,status:406" in finalized_missing


def test_finalize_does_not_touch_commas_inside_the_regex():
    rule = 'SecRule ARGS "@rx a, b" "id:79303, phase:2, deny, status:403, msg:\'x, y\'"'
    finalized = finalize_rule(rule)
    assert '"@rx a, b"' in finalized
    assert "id:79303,phase:2,deny,status:406" in finalized
    assert "@rx a,  b" not in finalized


def test_ensure_rule_id_adds_or_replaces_the_requested_id():
    rule = 'SecRule ARGS "@rx x" "phase:2,deny,status:406"'
    assert "id:79888" in ensure_rule_id(rule, 79888)

    existing = 'SecRule ARGS "@rx x" "id:79301,phase:2,deny,status:406"'
    replaced = ensure_rule_id(existing, 79889)
    assert "id:79889" in replaced
    assert "id:79301" not in replaced


def test_parser_groups_chains():
    parsed = parse_modsec_rules(finalize_rule(CHAIN_RULE))
    assert len(parsed) == 2
    assert parsed[0].has_chain is True
    assert parsed[0].rule_id == "79300"
    assert parsed[1].has_chain is False
    assert parsed[1].transforms == ["none", "urlDecodeUni", "lowercase"]


def test_lint_allows_chained_links_without_id_and_phase():
    warnings = lint_rule_structure(finalize_rule(CHAIN_RULE))
    assert warnings == []


def test_lint_flags_missing_id_on_a_starter():
    warnings = lint_rule_structure('SecRule ARGS "@rx x" "phase:2,deny,status:406"')
    assert any("no id" in warning for warning in warnings)


def test_lint_flags_escaped_repetition_brace():
    warnings = lint_regexes('SecRule ARGS "@rx a.\\{0,2}b" "id:1,phase:2,deny,status:406"')
    assert any("literal brace" in warning for warning in warnings)


def test_self_test_passes_when_attack_matches_and_benign_is_clean():
    result = run_self_test(
        finalize_rule(CHAIN_RULE),
        attack_samples=["{{7*7}}"],
        benign_samples=["John Smith"],
    )
    assert result.passed is True
    assert result.attack_results[0].matched is True
    assert result.benign_results[0].matched is False
    # The URI scope condition is not applied to a body payload sample.
    assert "unsupported_transforms" in result.public()


def test_self_test_flags_a_benign_value_that_matches_the_payload_rule():
    rule = 'SecRule ARGS:q "@rx ^(?:a|b)$" "id:79304,phase:2,t:none,deny,status:406"'
    result = run_self_test(rule, attack_samples=["a"], benign_samples=["b"])
    assert result.passed is False
    assert result.benign_results[0].matched is True


def test_self_test_requires_all_payload_links_in_a_chain_to_match():
    rule = finalize_rule(
        'SecRule ARGS:a "@rx token" "id:79305,phase:2,t:none,deny,status:406,chain"\n'
        'SecRule ARGS:b "@rx sibling" "t:none"'
    )
    partial = run_self_test(rule, attack_samples=["token"], benign_samples=["hello"])
    assert partial.attack_results[0].matched is False
    assert partial.passed is False

    both = run_self_test(rule, attack_samples=["token sibling"], benign_samples=["hello"])
    assert both.attack_results[0].matched is True
    assert both.passed is True


def test_self_test_fails_when_no_attack_samples_are_supplied():
    rule = 'SecRule ARGS "@rx x" "id:79306,phase:2,deny,status:406"'
    result = run_self_test(rule, attack_samples=[], benign_samples=["hello"])
    assert result.passed is False
    assert result.notes


def test_self_test_fails_when_no_benign_samples_are_supplied():
    rule = 'SecRule ARGS "@rx token" "id:79308,phase:2,deny,status:406"'
    result = run_self_test(rule, attack_samples=["token"], benign_samples=[])
    assert result.passed is False
    assert any("benign samples" in note for note in result.notes)


def test_self_test_flags_a_pattern_that_does_not_compile():
    rule = 'SecRule ARGS "@rx (?<bad>[" "id:79307,phase:2,deny,status:406"'
    result = run_self_test(rule, attack_samples=["x"], benign_samples=["y"])
    assert result.lint_warnings
