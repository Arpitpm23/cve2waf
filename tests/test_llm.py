from __future__ import annotations

import json

import pytest

from cve2waf.llm import LLMClient, LLMConfigError, LLMError, UsageTracker, resolve_api_key
from cve2waf.models import LLMConfig


class FakeResponse:
    def __init__(self, payload: dict, status_code: int = 200):
        self._payload = payload
        self.status_code = status_code
        self.headers: dict[str, str] = {}
        self.text = json.dumps(payload)

    def json(self):
        return self._payload


def install_transport(monkeypatch, response: FakeResponse):
    calls: list[dict] = []

    def fake_request(method, url, headers=None, json=None, timeout=None):
        calls.append(
            {"method": method, "url": url, "headers": headers or {}, "body": json or {}}
        )
        return response

    monkeypatch.setattr("cve2waf.llm.requests.request", fake_request)
    return calls


def test_openai_compatible_request_and_usage(monkeypatch):
    calls = install_transport(
        monkeypatch,
        FakeResponse(
            {
                "choices": [{"message": {"content": "hello"}, "text": "fallback"}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 4},
            }
        ),
    )
    tracker = UsageTracker()
    client = LLMClient(
        LLMConfig(provider="openai", model="gpt-4o-mini", api_key="sk-test-key"),
        tracker,
    )
    assert client.complete(stage="brief", system="sys", user="usr") == "hello"
    assert calls[0]["url"] == "https://api.openai.com/v1/chat/completions"
    assert calls[0]["headers"]["Authorization"] == "Bearer sk-test-key"
    assert calls[0]["body"]["messages"] == [
        {"role": "system", "content": "sys"},
        {"role": "user", "content": "usr"},
    ]
    assert tracker.totals()["prompt_tokens"] == 10
    assert tracker.totals()["completion_tokens"] == 4
    assert tracker.totals()["total_tokens"] == 14


def test_openai_list_content_is_joined(monkeypatch):
    install_transport(
        monkeypatch,
        FakeResponse(
            {
                "choices": [
                    {
                        "message": {
                            "content": [
                                {"type": "text", "text": "part one"},
                                {"type": "text", "text": "part two"},
                            ]
                        }
                    }
                ]
            }
        ),
    )
    client = LLMClient(
        LLMConfig(provider="openai", model="gpt-4o-mini", api_key="sk-test-key"),
        UsageTracker(),
    )
    assert client.complete(stage="brief", system="s", user="u") == "part one\npart two"


def test_anthropic_native_request(monkeypatch):
    calls = install_transport(
        monkeypatch,
        FakeResponse(
            {
                "content": [{"type": "text", "text": "anthropic reply"}],
                "usage": {"input_tokens": 7, "output_tokens": 3},
            }
        ),
    )
    tracker = UsageTracker()
    client = LLMClient(
        LLMConfig(provider="anthropic", model="claude-sonnet-4-5", api_key="sk-ant"),
        tracker,
    )
    assert client.complete(stage="rule", system="sys", user="usr") == "anthropic reply"
    assert calls[0]["url"] == "https://api.anthropic.com/v1/messages"
    assert calls[0]["headers"]["x-api-key"] == "sk-ant"
    assert "Authorization" not in calls[0]["headers"]
    assert calls[0]["body"]["system"] == "sys"
    assert calls[0]["body"]["messages"] == [{"role": "user", "content": "usr"}]
    assert tracker.totals()["total_tokens"] == 10


def test_gemini_native_request_strips_models_prefix(monkeypatch):
    calls = install_transport(
        monkeypatch,
        FakeResponse(
            {
                "candidates": [{"content": {"parts": [{"text": "gemini reply"}]}}],
                "usageMetadata": {
                    "promptTokenCount": 6,
                    "candidatesTokenCount": 2,
                    "totalTokenCount": 8,
                },
            }
        ),
    )
    tracker = UsageTracker()
    client = LLMClient(
        LLMConfig(
            provider="gemini",
            model="models/gemini-2.5-flash",
            api_key="gemini-key",
        ),
        tracker,
    )
    assert client.complete(stage="rule", system="sys", user="usr") == "gemini reply"
    assert (
        calls[0]["url"]
        == "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent"
    )
    assert calls[0]["headers"]["x-goog-api-key"] == "gemini-key"
    assert tracker.totals()["total_tokens"] == 8


def test_api_error_redacts_the_key(monkeypatch):
    install_transport(
        monkeypatch,
        FakeResponse(
            {
                "error": {
                    "message": "invalid key sk-very-secret-token for this request"
                }
            },
            status_code=401,
        ),
    )
    client = LLMClient(
        LLMConfig(provider="openai", model="gpt-4o-mini", api_key="sk-very-secret-token"),
        UsageTracker(),
    )
    with pytest.raises(LLMConfigError) as excinfo:
        client.complete(stage="brief", system="s", user="u")
    message = str(excinfo.value)
    assert "sk-very-secret-token" not in message
    assert "***REDACTED***" in message


def test_server_key_is_used_as_a_fallback(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "sk-server-side")
    config = LLMConfig(provider="openai", model="gpt-4o-mini")
    assert resolve_api_key(config) == "sk-server-side"


def test_missing_provider_key_is_a_config_error(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "")
    with pytest.raises(LLMConfigError, match="requires an API key"):
        LLMClient(LLMConfig(provider="openai", model="gpt-4o-mini"), UsageTracker())


def test_empty_response_is_an_llm_error(monkeypatch):
    install_transport(
        monkeypatch,
        FakeResponse({"choices": [{"message": {"content": ""}}]}),
    )
    client = LLMClient(
        LLMConfig(provider="openai", model="gpt-4o-mini", api_key="sk-test-key"),
        UsageTracker(),
    )
    with pytest.raises(LLMError, match="empty response"):
        client.complete(stage="brief", system="s", user="u")
