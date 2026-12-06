from __future__ import annotations

import pytest
from pydantic import ValidationError

from cve2waf.models import LLMConfig, RunRequest


def make_llm(**overrides) -> dict:
    payload = {"provider": "openrouter", "model": "openai/gpt-4o-mini", "api_key": "sk-test"}
    payload.update(overrides)
    return payload


def make_request(**overrides) -> dict:
    payload = {"cve": "CVE-2024-3400", "llm": make_llm(), "authorized": False}
    payload.update(overrides)
    return payload


def test_cve_is_normalised_and_public_payload_never_contains_secrets():
    request = RunRequest(**make_request(cve="  cve-2021-44228 ", github_token="ghp_secret"))
    assert request.cve == "CVE-2021-44228"
    public = request.public()
    assert "sk-test" not in str(public)
    assert "ghp_secret" not in str(public)
    assert public["llm"]["model"] == "openai/gpt-4o-mini"


@pytest.mark.parametrize(
    "cve",
    ["CVE-21-1", "CVE-2024-123", "not-a-cve", "CVE-2024-" + "1" * 30],
)
def test_invalid_cves_are_rejected(cve):
    with pytest.raises(ValidationError):
        RunRequest(**make_request(cve=cve))


def test_live_probe_requires_authorisation():
    with pytest.raises(ValidationError, match="authorised"):
        RunRequest(**make_request(test_site="https://staging.example.com", authorized=False))


def test_test_site_is_accepted_with_authorisation():
    request = RunRequest(
        **make_request(test_site="https://staging.example.com/", authorized=True)
    )
    assert request.test_site == "https://staging.example.com"
    assert request.authorized is True


def test_test_site_rejects_credentials_and_fragments():
    with pytest.raises(ValidationError, match="credentials"):
        RunRequest(**make_request(test_site="https://user:pass@example.com", authorized=True))
    with pytest.raises(ValidationError, match="fragment"):
        RunRequest(**make_request(test_site="https://example.com/#frag", authorized=True))


def test_rule_id_must_be_in_custom_band():
    assert RunRequest(**make_request(rule_id=79300)).rule_id == 79300
    with pytest.raises(ValidationError, match="79300"):
        RunRequest(**make_request(rule_id=12345))


def test_blocked_status_must_be_valid_and_non_empty():
    request = RunRequest(**make_request(blocked_status=[403, 200, 403]))
    assert request.blocked_status == [200, 403]
    with pytest.raises(ValidationError):
        RunRequest(**make_request(blocked_status=[]))
    with pytest.raises(ValidationError):
        RunRequest(**make_request(blocked_status=[999]))


def test_custom_provider_requires_base_url():
    with pytest.raises(ValidationError, match="base URL"):
        LLMConfig(provider="custom", model="local-model")


def test_provider_key_can_be_omitted_for_server_side_fallback():
    config = LLMConfig(provider="openai", model="gpt-4o-mini")
    assert config.api_key_value() == ""


def test_base_url_rejects_embedded_credentials():
    with pytest.raises(ValidationError, match="credentials"):
        LLMConfig(
            provider="custom",
            model="local",
            base_url="http://user:pass@localhost:1234/v1",
        )
