"""Configuration management and local storage paths for Sentinux."""

from __future__ import annotations

import os
from pathlib import Path

from dotenv import load_dotenv

from sentinux.i18n import get_active_language, normalize_lang_code
from sentinux.models import AIConfig, AIProviderType

load_dotenv()

DEFAULT_MODELS: dict[AIProviderType, str] = {
    AIProviderType.OLLAMA: "llama3.1:8b",
    AIProviderType.OPENAI: "gpt-4o-mini",
    AIProviderType.ANTHROPIC: "claude-3-5-sonnet-latest",
    AIProviderType.GEMINI: "gemini-2.5-flash",
    AIProviderType.MISTRAL: "mistral-small-latest",
    AIProviderType.OPENROUTER: "openai/gpt-4o-mini",
    AIProviderType.CUSTOM: "local-model",
    AIProviderType.NONE: "",
}

DEFAULT_BASE_URLS: dict[AIProviderType, str] = {
    AIProviderType.OLLAMA: "http://127.0.0.1:11434",
    AIProviderType.OPENAI: "https://api.openai.com/v1",
    AIProviderType.ANTHROPIC: "https://api.anthropic.com/v1",
    AIProviderType.GEMINI: "https://generativelanguage.googleapis.com/v1beta",
    AIProviderType.MISTRAL: "https://api.mistral.ai/v1",
    AIProviderType.OPENROUTER: "https://openrouter.ai/api/v1",
    AIProviderType.CUSTOM: "http://127.0.0.1:8080/v1",
    AIProviderType.NONE: "",
}

ENV_API_KEY_MAP: dict[AIProviderType, str] = {
    AIProviderType.OPENAI: "OPENAI_API_KEY",
    AIProviderType.ANTHROPIC: "ANTHROPIC_API_KEY",
    AIProviderType.GEMINI: "GEMINI_API_KEY",
    AIProviderType.MISTRAL: "MISTRAL_API_KEY",
    AIProviderType.OPENROUTER: "OPENROUTER_API_KEY",
    AIProviderType.CUSTOM: "SENTINUX_CUSTOM_API_KEY",
}


def get_data_dir() -> Path:
    """Return Sentinux's local state directory (~/.sentinux)."""
    override = os.getenv("SENTINUX_DATA_DIR")
    base = Path(override) if override else Path.home() / ".sentinux"
    base.mkdir(parents=True, exist_ok=True)
    return base


def get_reports_dir() -> Path:
    path = get_data_dir() / "reports"
    path.mkdir(parents=True, exist_ok=True)
    return path


def get_scripts_dir() -> Path:
    path = get_data_dir() / "scripts"
    path.mkdir(parents=True, exist_ok=True)
    return path


def get_known_findings_file() -> Path:
    return get_data_dir() / "known_findings.json"


def load_default_ai_config(
    provider: AIProviderType | str | None = None,
    model: str | None = None,
    base_url: str | None = None,
    api_key: str | None = None,
    privacy_scrub: bool | None = None,
    language: str | None = None,
    auth_header_name: str | None = None,
    auth_scheme: str | None = None,
    strict_cloud_mode: bool | None = None,
) -> AIConfig:
    """Build an AIConfig combining explicit overrides and environment variables."""
    raw_provider = str(provider or os.getenv("SENTINUX_AI_PROVIDER", "none")).lower().strip()
    try:
        provider_enum = AIProviderType(raw_provider)
    except ValueError:
        provider_enum = AIProviderType.NONE

    resolved_base_url = base_url
    if not resolved_base_url:
        if provider_enum == AIProviderType.OLLAMA:
            resolved_base_url = os.getenv(
                "SENTINUX_OLLAMA_URL", DEFAULT_BASE_URLS[AIProviderType.OLLAMA]
            )
        elif provider_enum == AIProviderType.CUSTOM:
            resolved_base_url = os.getenv(
                "SENTINUX_CUSTOM_BASE_URL", DEFAULT_BASE_URLS[AIProviderType.CUSTOM]
            )
        else:
            resolved_base_url = DEFAULT_BASE_URLS.get(provider_enum, "")

    resolved_model = model
    if not resolved_model:
        if provider_enum == AIProviderType.OLLAMA:
            resolved_model = os.getenv("SENTINUX_OLLAMA_MODEL", DEFAULT_MODELS[AIProviderType.OLLAMA])
        elif provider_enum == AIProviderType.CUSTOM:
            resolved_model = os.getenv("SENTINUX_CUSTOM_MODEL", DEFAULT_MODELS[AIProviderType.CUSTOM])
        else:
            resolved_model = DEFAULT_MODELS.get(provider_enum, "")

    resolved_api_key = api_key or ""
    if not resolved_api_key and provider_enum in ENV_API_KEY_MAP:
        resolved_api_key = os.getenv(ENV_API_KEY_MAP[provider_enum], "")

    if privacy_scrub is None:
        env_scrub = os.getenv("SENTINUX_PRIVACY_SCRUB", "true").lower()
        resolved_scrub = env_scrub not in ("0", "false", "no")
    else:
        resolved_scrub = privacy_scrub

    resolved_lang = normalize_lang_code(language) or get_active_language()
    resolved_header = (
        auth_header_name
        if auth_header_name is not None
        else os.getenv("SENTINUX_AUTH_HEADER", "Authorization")
    )
    resolved_scheme = (
        auth_scheme
        if auth_scheme is not None
        else os.getenv("SENTINUX_AUTH_SCHEME", "Bearer")
    )
    resolved_strict = True if strict_cloud_mode is None else strict_cloud_mode

    return AIConfig(
        provider=provider_enum,
        model=resolved_model,
        base_url=resolved_base_url,
        api_key=resolved_api_key,
        auth_header_name=resolved_header or "Authorization",
        auth_scheme=resolved_scheme,
        privacy_scrub=resolved_scrub,
        strict_cloud_mode=resolved_strict,
        language=resolved_lang,
    )
