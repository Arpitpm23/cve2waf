"""Provider catalogue shared by the API, the UI and the LLM client."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Dict, List


@dataclass(frozen=True)
class Provider:
    id: str
    label: str
    kind: str  # openai | anthropic | gemini
    base_url: str
    key_env: str | None
    requires_key: bool
    default_model: str
    model_examples: List[str]
    docs_url: str
    base_url_editable: bool = False
    notes: str = ""


PROVIDERS: Dict[str, Provider] = {
    "openrouter": Provider(
        id="openrouter",
        label="OpenRouter",
        kind="openai",
        base_url="https://openrouter.ai/api/v1",
        key_env="OPENROUTER_API_KEY",
        requires_key=True,
        default_model="openai/gpt-4o-mini",
        model_examples=[
            "openai/gpt-4o-mini",
            "anthropic/claude-sonnet-4.5",
            "google/gemini-2.5-flash",
            "deepseek/deepseek-chat",
            "meta-llama/llama-3.3-70b-instruct",
        ],
        docs_url="https://openrouter.ai/keys",
        notes="One API key for most hosted models. Free model ids end in :free.",
    ),
    "openai": Provider(
        id="openai",
        label="OpenAI",
        kind="openai",
        base_url="https://api.openai.com/v1",
        key_env="OPENAI_API_KEY",
        requires_key=True,
        default_model="gpt-4o-mini",
        model_examples=["gpt-4o-mini", "gpt-4.1-mini", "o4-mini"],
        docs_url="https://platform.openai.com/api-keys",
    ),
    "anthropic": Provider(
        id="anthropic",
        label="Anthropic",
        kind="anthropic",
        base_url="https://api.anthropic.com/v1",
        key_env="ANTHROPIC_API_KEY",
        requires_key=True,
        default_model="claude-sonnet-4-5",
        model_examples=["claude-sonnet-4-5", "claude-haiku-4-5"],
        docs_url="https://console.anthropic.com/settings/keys",
    ),
    "gemini": Provider(
        id="gemini",
        label="Google Gemini",
        kind="gemini",
        base_url="https://generativelanguage.googleapis.com/v1beta",
        key_env="GEMINI_API_KEY",
        requires_key=True,
        default_model="gemini-2.5-flash",
        model_examples=["gemini-2.5-flash", "gemini-2.5-pro"],
        docs_url="https://aistudio.google.com/apikey",
    ),
    "groq": Provider(
        id="groq",
        label="Groq",
        kind="openai",
        base_url="https://api.groq.com/openai/v1",
        key_env="GROQ_API_KEY",
        requires_key=True,
        default_model="llama-3.3-70b-versatile",
        model_examples=["llama-3.3-70b-versatile", "deepseek-r1-distill-llama-70b"],
        docs_url="https://console.groq.com/keys",
    ),
    "deepseek": Provider(
        id="deepseek",
        label="DeepSeek",
        kind="openai",
        base_url="https://api.deepseek.com/v1",
        key_env="DEEPSEEK_API_KEY",
        requires_key=True,
        default_model="deepseek-chat",
        model_examples=["deepseek-chat", "deepseek-reasoner"],
        docs_url="https://platform.deepseek.com/api_keys",
    ),
    "mistral": Provider(
        id="mistral",
        label="Mistral AI",
        kind="openai",
        base_url="https://api.mistral.ai/v1",
        key_env="MISTRAL_API_KEY",
        requires_key=True,
        default_model="mistral-large-latest",
        model_examples=["mistral-large-latest", "mistral-small-latest"],
        docs_url="https://console.mistral.ai/api-keys",
    ),
    "xai": Provider(
        id="xai",
        label="xAI",
        kind="openai",
        base_url="https://api.x.ai/v1",
        key_env="XAI_API_KEY",
        requires_key=True,
        default_model="grok-3-mini",
        model_examples=["grok-3-mini", "grok-4"],
        docs_url="https://console.x.ai",
    ),
    "together": Provider(
        id="together",
        label="Together AI",
        kind="openai",
        base_url="https://api.together.xyz/v1",
        key_env="TOGETHER_API_KEY",
        requires_key=True,
        default_model="meta-llama/Llama-3.3-70B-Instruct-Turbo",
        model_examples=[
            "meta-llama/Llama-3.3-70B-Instruct-Turbo",
            "Qwen/Qwen2.5-72B-Instruct-Turbo",
        ],
        docs_url="https://api.together.xyz/settings/api-keys",
    ),
    "ollama": Provider(
        id="ollama",
        label="Ollama (local)",
        kind="openai",
        base_url="http://localhost:11434/v1",
        key_env=None,
        requires_key=False,
        default_model="llama3.1",
        model_examples=["llama3.1", "qwen2.5-coder", "mistral"],
        docs_url="https://ollama.com",
        base_url_editable=True,
        notes="Runs on your machine. Start Ollama before analysing.",
    ),
    "custom": Provider(
        id="custom",
        label="Custom OpenAI-compatible",
        kind="openai",
        base_url="",
        key_env=None,
        requires_key=False,
        default_model="",
        model_examples=[],
        docs_url="",
        base_url_editable=True,
        notes="Point at any /v1 endpoint: vLLM, LM Studio, LiteLLM proxy, a gateway…",
    ),
}


def public_providers() -> List[dict]:
    out = []
    for provider in PROVIDERS.values():
        item = asdict(provider)
        item["server_key_configured"] = False  # filled by the API layer
        out.append(item)
    return out
