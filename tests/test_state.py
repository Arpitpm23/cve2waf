from __future__ import annotations

from types import SimpleNamespace

import pytest

from cve2waf import state


@pytest.fixture()
def runs_dir(monkeypatch, tmp_path):
    monkeypatch.setattr(
        state,
        "settings",
        SimpleNamespace(runs_dir=tmp_path, default_rule_id=79300),
    )
    return tmp_path


def test_rule_ids_reserve_in_sequence(runs_dir):
    assert state.reserve_rule_id() == 79300
    assert state.reserve_rule_id() == 79301


def test_claiming_a_custom_rule_id_skips_it_later(runs_dir):
    state.claim_rule_id(79350)
    assert state.reserve_rule_id() == 79351
    # Claiming a lower id must not move the allocator backwards.
    state.claim_rule_id(79310)
    assert state.reserve_rule_id() == 79352


def test_run_id_validation_blocks_traversal(runs_dir):
    assert state.is_valid_run_id("20260101T000000Z-CVE-2024-0000-abcdef")
    assert not state.is_valid_run_id("../etc/passwd")
    assert not state.is_valid_run_id("a/../../b")
    with pytest.raises(ValueError):
        state.run_dir("../escape")


def test_recent_runs_ignore_invalid_metadata(runs_dir):
    good = runs_dir / "20260101T000000Z-CVE-2024-0000-abcdef"
    good.mkdir()
    (good / "meta.json").write_text(
        '{"run_id": "20260101T000000Z-CVE-2024-0000-abcdef", "created_at": "2026-01-01T00:00:00Z"}',
        encoding="utf-8",
    )
    bad = runs_dir / "20260101T000000Z-CVE-2024-0001-badbad"
    bad.mkdir()
    (bad / "meta.json").write_text('{"run_id": "../../etc"}', encoding="utf-8")

    recent = state.list_recent_runs()
    assert [item["run_id"] for item in recent] == [
        "20260101T000000Z-CVE-2024-0000-abcdef"
    ]
