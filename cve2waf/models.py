"""API request/response models and input validation."""

from __future__ import annotations

import re
from typing import List, Optional
from urllib.parse import urlparse

from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator, model_validator

from .providers import PROVIDERS

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)

DEFAULT_BLOCKED_STATUS = [402, 403, 406, 503]
DEFAULT_BLOCKED_MARKERS = [
    "blocked",
    "open rusty",
    "access denied",
    "request rejected",
]

MIN_RULE_ID = 79300
MAX_RULE_ID = 79999


class LLMConfig(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    provider: str = Field(default="openrouter", max_length=40)
    model: str = Field(min_length=1, max_length=200)
    api_key: Optional[SecretStr] = None
    base_url: Optional[str] = Field(default=None, max_length=500)
    max_tokens: int = Field(default=4096, ge=256, le=32768)
    temperature: float = Field(default=0.1, ge=0.0, le=2.0)

    @field_validator("provider")
    @classmethod
    def validate_provider(cls, value: str) -> str:
        value = value.strip().lower()
        if value not in PROVIDERS:
            raise ValueError(
                f"Unknown provider '{value}'. Choose one of: {', '.join(sorted(PROVIDERS))}."
            )
        return value

    @field_validator("base_url")
    @classmethod
    def validate_base_url(cls, value: Optional[str]) -> Optional[str]:
        if not value:
            return None
        value = value.strip().rstrip("/")
        parsed = urlparse(value)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ValueError("Base URL must be a valid http(s) URL.")
        if parsed.username or parsed.password:
            raise ValueError("Base URL must not contain credentials.")
        return value

    @model_validator(mode="after")
    def validate_provider_specifics(self) -> "LLMConfig":
        provider = PROVIDERS[self.provider]
        if self.provider == "custom" and not self.base_url:
            raise ValueError("Custom OpenAI-compatible provider requires a base URL.")
        if self.base_url and not provider.base_url_editable:
            # Allow an explicit override (e.g. a corporate gateway) but keep it deliberate.
            parsed = urlparse(self.base_url)
            if parsed.scheme not in {"http", "https"}:
                raise ValueError("Base URL must be http(s).")
        return self

    def api_key_value(self) -> str:
        return self.api_key.get_secret_value().strip() if self.api_key else ""

    def public(self) -> dict:
        return {
            "provider": self.provider,
            "model": self.model,
            "base_url": self.base_url or PROVIDERS[self.provider].base_url,
            "max_tokens": self.max_tokens,
            "temperature": self.temperature,
        }


class RunRequest(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    cve: str = Field(min_length=10, max_length=30)
    llm: LLMConfig
    github_token: Optional[SecretStr] = None
    test_site: Optional[str] = Field(default=None, max_length=500)
    authorized: bool = False
    rule_id: Optional[int] = None
    blocked_status: List[int] = Field(default_factory=lambda: list(DEFAULT_BLOCKED_STATUS))
    blocked_markers: List[str] = Field(default_factory=lambda: list(DEFAULT_BLOCKED_MARKERS))
    probe_timeout: int = Field(default=20, ge=3, le=120)

    @field_validator("cve")
    @classmethod
    def validate_cve(cls, value: str) -> str:
        value = value.strip().upper()
        if not CVE_RE.match(value):
            raise ValueError("CVE must look like CVE-2024-3400.")
        return value

    @field_validator("test_site")
    @classmethod
    def validate_test_site(cls, value: Optional[str]) -> Optional[str]:
        if not value or not value.strip():
            return None
        value = value.strip().rstrip("/")
        parsed = urlparse(value)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ValueError("Test site must be a valid http(s) base URL.")
        if parsed.username or parsed.password:
            raise ValueError("Test site URL must not contain credentials.")
        if parsed.fragment:
            raise ValueError("Test site URL must not contain a fragment.")
        return value

    @field_validator("rule_id")
    @classmethod
    def validate_rule_id(cls, value: Optional[int]) -> Optional[int]:
        if value is None:
            return None
        if not (MIN_RULE_ID <= value <= MAX_RULE_ID):
            raise ValueError(
                f"Rule id must be in the custom band {MIN_RULE_ID}-{MAX_RULE_ID}."
            )
        return value

    @field_validator("blocked_status")
    @classmethod
    def validate_blocked_status(cls, value: List[int]) -> List[int]:
        cleaned = sorted({int(v) for v in value})
        if not cleaned:
            raise ValueError("At least one blocked status code is required.")
        for code in cleaned:
            if not (100 <= code <= 599):
                raise ValueError(f"Invalid HTTP status code: {code}")
        return cleaned

    @field_validator("blocked_markers")
    @classmethod
    def validate_blocked_markers(cls, value: List[str]) -> List[str]:
        cleaned = []
        for marker in value:
            marker = marker.strip()
            if marker and marker.lower() not in {m.lower() for m in cleaned}:
                cleaned.append(marker[:80])
        if len(cleaned) > 12:
            raise ValueError("At most 12 blocked markers are allowed.")
        return cleaned

    @model_validator(mode="after")
    def validate_authorization(self) -> "RunRequest":
        if self.test_site and not self.authorized:
            raise ValueError(
                "You must confirm you are authorised to test the supplied site before a live probe can run."
            )
        return self

    def github_token_value(self) -> str:
        return self.github_token.get_secret_value().strip() if self.github_token else ""

    def public(self) -> dict:
        return {
            "cve": self.cve,
            "llm": self.llm.public(),
            "test_site": self.test_site,
            "rule_id": self.rule_id,
            "blocked_status": self.blocked_status,
            "blocked_markers": self.blocked_markers,
            "probe_timeout": self.probe_timeout,
        }


class TestConnectionRequest(BaseModel):
    llm: LLMConfig
