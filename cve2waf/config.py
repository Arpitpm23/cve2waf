"""Runtime configuration. Everything here is optional — the app runs with defaults."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

_PACKAGE_DIR = Path(__file__).resolve().parent


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, "").strip())
    except (TypeError, ValueError):
        return default


@dataclass(frozen=True)
class Settings:
    app_name: str = "CVE2WAF"
    version: str = "0.1.4"
    # Relative paths resolve against the process working directory, which matches the
    # documented `./runs` layout for both a source checkout and an installed console script.
    runs_dir: Path = field(
        default_factory=lambda: Path(
            os.getenv("CVE2WAF_RUNS_DIR", "runs")
        ).expanduser()
    )
    reference_file: Path = field(
        default_factory=lambda: _PACKAGE_DIR / "reference" / "modsec_v2_reference.md"
    )
    web_dir: Path = field(default_factory=lambda: _PACKAGE_DIR / "web")

    # When false, targets resolving to loopback/private/link-local addresses are rejected.
    # Default is true because the app is meant to be self-hosted and test local lab/staging
    # environments. Set CVE2WAF_ALLOW_PRIVATE_TARGETS=0 on a public deployment.
    allow_private_targets: bool = field(
        default_factory=lambda: _env_bool("CVE2WAF_ALLOW_PRIVATE_TARGETS", True)
    )

    # Server-side fallback credentials. Prefer leaving these unset and entering keys in the UI.
    allow_server_keys: bool = field(
        default_factory=lambda: _env_bool("CVE2WAF_ALLOW_SERVER_KEYS", True)
    )

    # Optional HTTP Basic auth for a shared or internet-facing deployment. Set both values
    # or neither; setting only one fails closed. Render's health check remains public.
    basic_auth_user: str = field(
        default_factory=lambda: os.getenv("CVE2WAF_BASIC_AUTH_USER", "").strip()
    )
    basic_auth_password: str = field(
        default_factory=lambda: os.getenv("CVE2WAF_BASIC_AUTH_PASSWORD", "")
    )

    request_timeout: int = field(
        default_factory=lambda: _env_int("CVE2WAF_PROBE_TIMEOUT", 25)
    )
    llm_timeout: int = field(
        default_factory=lambda: _env_int("CVE2WAF_LLM_TIMEOUT", 180)
    )
    max_evidence_items: int = field(
        default_factory=lambda: _env_int("CVE2WAF_MAX_EVIDENCE_ITEMS", 24)
    )
    max_jobs_in_memory: int = field(
        default_factory=lambda: _env_int("CVE2WAF_MAX_JOBS", 100)
    )
    max_concurrent_runs: int = field(
        default_factory=lambda: _env_int("CVE2WAF_MAX_CONCURRENT_RUNS", 3)
    )
    default_rule_id: int = field(
        default_factory=lambda: _env_int("CVE2WAF_DEFAULT_RULE_ID", 79300)
    )


settings = Settings()


def ensure_runtime_dirs() -> None:
    settings.runs_dir.mkdir(parents=True, exist_ok=True)
    (settings.runs_dir / ".cache").mkdir(parents=True, exist_ok=True)
