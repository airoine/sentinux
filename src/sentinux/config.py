"""Configuration management, persistent AI model preferences, and local storage paths."""

from __future__ import annotations

import os
from pathlib import Path

from dotenv import load_dotenv

from sentinux.i18n import get_active_language, load_ui_prefs, normalize_lang_code, save_ui_prefs
from sentinux.models import AIConfig, AIProviderType

load_dotenv()

# Fallback defaults used only when offline or before live model discovery returns results.
DEFAULT_MODELS: dict[AIProviderType, str] = {
    AIProviderType.OLLAMA: "llama3.2:latest",
    AIProviderType.OPENAI: "gpt-4.1",
    AIProviderType.ANTHROPIC: "claude-sonnet-4-5",
    AIProviderType.GEMINI: "gemini-2.5-flash",
    AIProviderType.MISTRAL: "mistral-large-latest",
    AIProviderType.OPENROUTER: "openai/gpt-4.1",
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


# ── Persistent non-secret AI preferences (provider, model per provider, custom URL) ──


def _provider_key(provider: AIProviderType | str) -> str:
    return provider.value if isinstance(provider, AIProviderType) else str(provider).strip().lower()


def get_saved_ai_provider() -> AIProviderType | None:
    """Return the user's persisted default AI provider, or None if not yet set."""
    prefs = load_ui_prefs()
    raw = str(prefs.get("ai_provider", "")).strip().lower()
    if not raw:
        return None
    try:
        return AIProviderType(raw)
    except ValueError:
        return None


def save_ai_provider_pref(provider: AIProviderType | str) -> None:
    """Persist the user's selected AI provider for next launch (non-secret)."""
    save_ui_prefs({"ai_provider": _provider_key(provider)})


def get_saved_ai_model(provider: AIProviderType | str) -> str | None:
    """Return the user's pinned default model for a given provider, or None (auto-latest)."""
    key = _provider_key(provider)
    prefs = load_ui_prefs()
    models_map = prefs.get("ai_models")
    if isinstance(models_map, dict):
        val = str(models_map.get(key, "")).strip()
        if val:
            return val
    return None


def save_ai_model_pref(provider: AIProviderType | str, model: str) -> None:
    """Persist the user's chosen model as the default for that provider on future launches."""
    key = _provider_key(provider)
    cleaned = model.strip()
    if not key or key == AIProviderType.NONE.value or not cleaned:
        return
    prefs = load_ui_prefs()
    models_map = prefs.get("ai_models")
    if not isinstance(models_map, dict):
        models_map = {}
    models_map[key] = cleaned
    save_ui_prefs({"ai_models": models_map, "ai_provider": key})


def clear_saved_ai_model_pref(provider: AIProviderType | str | None = None) -> None:
    """Remove pinned model(s) so Sentinux reverts to auto-selecting the latest released model."""
    prefs = load_ui_prefs()
    models_map = prefs.get("ai_models")
    if not isinstance(models_map, dict):
        return
    if provider is None:
        save_ui_prefs({"ai_models": {}})
        return
    key = _provider_key(provider)
    if key in models_map:
        models_map.pop(key, None)
        save_ui_prefs({"ai_models": models_map})


def get_saved_ai_base_url(provider: AIProviderType | str) -> str | None:
    """Return a saved custom base URL for a provider (useful for Ollama / Custom endpoints)."""
    key = _provider_key(provider)
    prefs = load_ui_prefs()
    urls_map = prefs.get("ai_base_urls")
    if isinstance(urls_map, dict):
        val = str(urls_map.get(key, "")).strip()
        if val:
            return val
    return None


def save_ai_base_url_pref(provider: AIProviderType | str, base_url: str) -> None:
    """Persist custom base URL for Ollama / Custom providers."""
    key = _provider_key(provider)
    cleaned = base_url.strip()
    if not key or key == AIProviderType.NONE.value or not cleaned:
        return
    prefs = load_ui_prefs()
    urls_map = prefs.get("ai_base_urls")
    if not isinstance(urls_map, dict):
        urls_map = {}
    urls_map[key] = cleaned
    save_ui_prefs({"ai_base_urls": urls_map})


def list_saved_ai_models() -> dict[str, str]:
    """Return a copy of all saved provider -> model defaults."""
    prefs = load_ui_prefs()
    models_map = prefs.get("ai_models")
    if not isinstance(models_map, dict):
        return {}
    return {str(k): str(v) for k, v in models_map.items() if str(v).strip()}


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
    """Build an AIConfig combining explicit overrides, saved user defaults, and env variables."""
    if provider is not None:
        raw_provider = _provider_key(provider)
    else:
        env_prov = os.getenv("SENTINUX_AI_PROVIDER")
        if env_prov:
            raw_provider = env_prov.lower().strip()
        else:
            saved_prov = get_saved_ai_provider()
            raw_provider = saved_prov.value if saved_prov else "none"

    try:
        provider_enum = AIProviderType(raw_provider)
    except ValueError:
        provider_enum = AIProviderType.NONE

    resolved_base_url = base_url
    if not resolved_base_url:
        if provider_enum == AIProviderType.OLLAMA:
            resolved_base_url = (
                os.getenv("SENTINUX_OLLAMA_URL")
                or get_saved_ai_base_url(provider_enum)
                or DEFAULT_BASE_URLS[AIProviderType.OLLAMA]
            )
        elif provider_enum == AIProviderType.CUSTOM:
            resolved_base_url = (
                os.getenv("SENTINUX_CUSTOM_BASE_URL")
                or get_saved_ai_base_url(provider_enum)
                or DEFAULT_BASE_URLS[AIProviderType.CUSTOM]
            )
        else:
            resolved_base_url = (
                get_saved_ai_base_url(provider_enum)
                or DEFAULT_BASE_URLS.get(provider_enum, "")
            )

    resolved_model = model
    if not resolved_model:
        saved_model = get_saved_ai_model(provider_enum)
        if provider_enum == AIProviderType.OLLAMA:
            resolved_model = (
                os.getenv("SENTINUX_OLLAMA_MODEL")
                or saved_model
                or DEFAULT_MODELS[AIProviderType.OLLAMA]
            )
        elif provider_enum == AIProviderType.CUSTOM:
            resolved_model = (
                os.getenv("SENTINUX_CUSTOM_MODEL")
                or saved_model
                or DEFAULT_MODELS[AIProviderType.CUSTOM]
            )
        else:
            resolved_model = saved_model or DEFAULT_MODELS.get(provider_enum, "")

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
