"""Provider-agnostic LLM client (OpenAI-compatible, Anthropic, Gemini).

Only the standard library plus `requests` is used, so the app stays light and keys can be
handled per request without any provider SDK initialisation side effects.
"""

from __future__ import annotations

import os
import random
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

import requests

from .config import settings
from .models import LLMConfig
from .providers import PROVIDERS, Provider
from .security import redact_secrets

RETRYABLE_STATUS = {408, 409, 425, 429, 500, 502, 503, 504}
MAX_RETRIES = 3


class LLMError(RuntimeError):
    pass


class LLMConfigError(LLMError):
    pass


@dataclass
class LLMResponse:
    text: str
    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0
    cost_usd: Optional[float] = None


@dataclass
class UsageRecord:
    stage: str
    provider: str
    model: str
    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0
    cost_usd: Optional[float] = None

    def public(self) -> dict:
        return {
            "stage": self.stage,
            "provider": self.provider,
            "model": self.model,
            "prompt_tokens": self.prompt_tokens,
            "completion_tokens": self.completion_tokens,
            "total_tokens": self.total_tokens,
            "cost_usd": self.cost_usd,
        }


@dataclass
class UsageTracker:
    records: List[UsageRecord] = field(default_factory=list)

    def add(self, record: UsageRecord) -> None:
        self.records.append(record)

    def totals(self) -> dict:
        prompt = sum(r.prompt_tokens for r in self.records)
        completion = sum(r.completion_tokens for r in self.records)
        total = sum(r.total_tokens or (r.prompt_tokens + r.completion_tokens) for r in self.records)
        costs = [r.cost_usd for r in self.records if r.cost_usd is not None]
        return {
            "prompt_tokens": prompt,
            "completion_tokens": completion,
            "total_tokens": total,
            "cost_usd": round(sum(costs), 6) if costs else None,
            "calls": len(self.records),
        }


def server_key_for(provider_id: str) -> str:
    if not settings.allow_server_keys:
        return ""
    provider = PROVIDERS.get(provider_id)
    if not provider or not provider.key_env:
        return ""
    return os.getenv(provider.key_env, "").strip()


def resolve_api_key(config: LLMConfig) -> str:
    key = config.api_key_value()
    if key:
        return key
    return server_key_for(config.provider)


def _join_openai_content(content: Any) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = []
        for block in content:
            if isinstance(block, dict):
                text = block.get("text") or block.get("content")
                if text:
                    parts.append(str(text))
            elif isinstance(block, str):
                parts.append(block)
        return "\n".join(parts)
    return str(content or "")


def _usage_from_openai(payload: dict) -> LLMResponse:
    usage = payload.get("usage") or {}
    prompt = int(usage.get("prompt_tokens") or 0)
    completion = int(usage.get("completion_tokens") or 0)
    total = int(usage.get("total_tokens") or (prompt + completion))
    cost = usage.get("cost", usage.get("total_cost"))
    if cost is None:
        cost = payload.get("total_cost")
    try:
        cost_value = float(cost) if cost is not None else None
    except (TypeError, ValueError):
        cost_value = None
    return LLMResponse("", prompt, completion, total, cost_value)


class LLMClient:
    def __init__(self, config: LLMConfig, tracker: UsageTracker):
        self.config = config
        self.tracker = tracker
        self.provider: Provider = PROVIDERS[config.provider]
        self.base_url = (config.base_url or self.provider.base_url).rstrip("/")
        self.api_key = resolve_api_key(config)
        self._secrets = [self.api_key] if self.api_key else []

        if self.provider.id != "custom" and not self.base_url:
            raise LLMConfigError(f"No base URL configured for {self.provider.label}.")
        if self.provider.requires_key and not self.api_key:
            raise LLMConfigError(
                f"{self.provider.label} requires an API key. Enter one in the form"
                + (f" or set {self.provider.key_env} on the server." if self.provider.key_env else ".")
            )

    # ------------------------------------------------------------------ public API
    def complete(
        self,
        *,
        stage: str,
        system: str,
        user: str,
        max_tokens: Optional[int] = None,
        temperature: Optional[float] = None,
        timeout: Optional[int] = None,
    ) -> str:
        if self.provider.kind == "anthropic":
            response = self._complete_anthropic(stage, system, user, max_tokens, temperature, timeout)
        elif self.provider.kind == "gemini":
            response = self._complete_gemini(stage, system, user, max_tokens, temperature, timeout)
        else:
            response = self._complete_openai(stage, system, user, max_tokens, temperature, timeout)

        self.tracker.add(
            UsageRecord(
                stage=stage,
                provider=self.provider.id,
                model=self.config.model,
                prompt_tokens=response.prompt_tokens,
                completion_tokens=response.completion_tokens,
                total_tokens=response.total_tokens,
                cost_usd=response.cost_usd,
            )
        )
        text = (response.text or "").strip()
        if not text:
            raise LLMError(f"{self.provider.label} returned an empty response for {stage}.")
        return text

    def ping(self) -> str:
        return self.complete(
            stage="Connection test",
            system="You are a connectivity check. Reply with exactly: OK",
            user="Reply with exactly: OK",
            max_tokens=8,
            temperature=0.0,
            timeout=45,
        )

    # ------------------------------------------------------------------ OpenAI-compatible
    def _complete_openai(
        self, stage: str, system: str, user: str, max_tokens: Optional[int],
        temperature: Optional[float], timeout: Optional[int],
    ) -> LLMResponse:
        url = f"{self.base_url}/chat/completions"
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        if self.provider.id == "openrouter":
            headers["X-Title"] = "CVE2WAF"
            referer = os.getenv("CVE2WAF_PUBLIC_URL", "").strip()
            if referer:
                headers["HTTP-Referer"] = referer

        body: Dict[str, Any] = {
            "model": self.config.model,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            "temperature": self.config.temperature if temperature is None else temperature,
            "max_tokens": max_tokens or self.config.max_tokens,
        }
        # Some reasoning endpoints reject temperature; retry without it on a 400 mentioning it.
        payload = self._request_with_retries("POST", url, headers, body, timeout, stage)
        if not payload.get("choices"):
            # Retry once without temperature for providers/models that disallow sampling controls.
            if "temperature" in body:
                body.pop("temperature", None)
                payload = self._request_with_retries("POST", url, headers, body, timeout, stage)
        if not payload.get("choices"):
            raise LLMError(f"{self.provider.label} response did not contain choices.")

        choice = payload["choices"][0]
        message = choice.get("message") or {}
        text = _join_openai_content(message.get("content"))
        if not text:
            text = _join_openai_content(choice.get("text"))
        response = _usage_from_openai(payload)
        response.text = text
        return response

    # ------------------------------------------------------------------ Anthropic
    def _complete_anthropic(
        self, stage: str, system: str, user: str, max_tokens: Optional[int],
        temperature: Optional[float], timeout: Optional[int],
    ) -> LLMResponse:
        url = f"{self.base_url}/messages"
        headers = {
            "Content-Type": "application/json",
            "x-api-key": self.api_key,
            "anthropic-version": "2023-06-01",
        }
        body = {
            "model": self.config.model,
            "max_tokens": max_tokens or self.config.max_tokens,
            "system": system,
            "messages": [{"role": "user", "content": user}],
            "temperature": self.config.temperature if temperature is None else temperature,
        }
        payload = self._request_with_retries("POST", url, headers, body, timeout, stage)
        blocks = payload.get("content") or []
        text = "\n".join(
            str(block.get("text", ""))
            for block in blocks
            if isinstance(block, dict) and block.get("type") == "text"
        ).strip()
        usage = payload.get("usage") or {}
        prompt = int(usage.get("input_tokens") or 0)
        completion = int(usage.get("output_tokens") or 0)
        return LLMResponse(text, prompt, completion, prompt + completion)

    # ------------------------------------------------------------------ Gemini
    def _complete_gemini(
        self, stage: str, system: str, user: str, max_tokens: Optional[int],
        temperature: Optional[float], timeout: Optional[int],
    ) -> LLMResponse:
        model = self.config.model
        if model.startswith("models/"):
            model = model[len("models/") :]
        url = f"{self.base_url}/models/{model}:generateContent"
        headers = {
            "Content-Type": "application/json",
            "x-goog-api-key": self.api_key,
        }
        body = {
            "systemInstruction": {"parts": [{"text": system}]},
            "contents": [{"role": "user", "parts": [{"text": user}]}],
            "generationConfig": {
                "temperature": self.config.temperature if temperature is None else temperature,
                "maxOutputTokens": max_tokens or self.config.max_tokens,
            },
        }
        payload = self._request_with_retries("POST", url, headers, body, timeout, stage)
        candidates = payload.get("candidates") or []
        if not candidates:
            feedback = payload.get("promptFeedback") or {}
            raise LLMError(f"Gemini returned no candidates. {feedback}")
        parts = ((candidates[0].get("content") or {}).get("parts") or [])
        text = "\n".join(str(part.get("text", "")) for part in parts if isinstance(part, dict)).strip()
        usage = payload.get("usageMetadata") or {}
        prompt = int(usage.get("promptTokenCount") or 0)
        completion = int(usage.get("candidatesTokenCount") or 0)
        total = int(usage.get("totalTokenCount") or (prompt + completion))
        return LLMResponse(text, prompt, completion, total)

    # ------------------------------------------------------------------ HTTP + retries
    def _request_with_retries(
        self,
        method: str,
        url: str,
        headers: Dict[str, str],
        body: Dict[str, Any],
        timeout: Optional[int],
        stage: str,
    ) -> dict:
        effective_timeout = timeout or settings.llm_timeout
        last_error = "unknown error"
        for attempt in range(1, MAX_RETRIES + 1):
            try:
                response = requests.request(
                    method,
                    url,
                    headers=headers,
                    json=body,
                    timeout=(10, effective_timeout),
                )
            except requests.RequestException as exc:
                last_error = f"network error: {exc}"
                if attempt < MAX_RETRIES:
                    self._sleep(attempt, None)
                    continue
                raise LLMError(
                    f"{self.provider.label} request failed after {MAX_RETRIES} attempts: "
                    f"{redact_secrets(last_error, self._secrets)}"
                ) from exc

            if response.status_code < 400:
                try:
                    return response.json()
                except ValueError as exc:
                    raise LLMError(
                        f"{self.provider.label} returned a non-JSON response for {stage}: "
                        f"{redact_secrets(response.text[:300], self._secrets)}"
                    ) from exc

            detail = self._error_detail(response)
            last_error = f"HTTP {response.status_code}: {detail}"
            if response.status_code in {401, 403}:
                raise LLMConfigError(
                    f"{self.provider.label} authentication failed (HTTP {response.status_code}). "
                    f"Check the API key and model. {detail}"
                )
            if response.status_code == 404:
                raise LLMConfigError(
                    f"{self.provider.label} returned 404 for model '{self.config.model}'. "
                    f"Check the model id. {detail}"
                )
            if response.status_code in RETRYABLE_STATUS and attempt < MAX_RETRIES:
                self._sleep(attempt, response.headers.get("Retry-After"))
                continue
            break

        raise LLMError(
            f"{self.provider.label} call failed ({stage}): "
            f"{redact_secrets(last_error, self._secrets)}"
        )

    def _error_detail(self, response: requests.Response) -> str:
        try:
            payload = response.json()
            error = payload.get("error", payload)
            if isinstance(error, dict):
                message = error.get("message") or error.get("detail") or str(error)
            else:
                message = str(error)
        except ValueError:
            message = response.text[:400]
        return redact_secrets(str(message)[:400], self._secrets)

    @staticmethod
    def _sleep(attempt: int, retry_after: Optional[str]) -> None:
        delay = min(2 ** attempt + random.uniform(0, 0.5), 20)
        if retry_after:
            try:
                delay = max(delay, min(float(retry_after), 30))
            except ValueError:
                pass
        time.sleep(delay)
