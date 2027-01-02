"""Unified AI provider client supporting local servers (Ollama, llama.cpp, vLLM) and cloud APIs."""

from __future__ import annotations

import re
from datetime import datetime
from typing import Any

import httpx

from sentinux.ai.scrubber import AIPrivacyBlockError, verify_safe_for_ai
from sentinux.config import DEFAULT_BASE_URLS, DEFAULT_MODELS, get_saved_ai_model
from sentinux.i18n import t
from sentinux.models import AIConfig, AIProviderType
from sentinux.secrets_vault import (
    get_all_stored_secrets_for_redaction,
    load_api_key_internal,
    redact_secrets_from_text,
)

OPENAI_COMPAT_PROVIDERS = {
    AIProviderType.OPENAI,
    AIProviderType.MISTRAL,
    AIProviderType.OPENROUTER,
    AIProviderType.CUSTOM,
}

NON_CHAT_TOKENS = (
    "embedding",
    "embed",
    "whisper",
    "tts",
    "dall-e",
    "moderation",
    "babbage",
    "davinci",
    "transcribe",
    "image",
    "imagen",
    "veo",
    "lyria",
    "audio",
    "realtime",
    "sora",
    "aqa",
    "robotics",
    "ocr",
    "voxtral",
    "rerank",
)


class AIProviderError(RuntimeError):
    """Raised when an AI provider request fails or is misconfigured."""


def _resolve_api_key(config: AIConfig) -> str:
    """Resolve API key: explicit in-memory config -> encrypted local vault/keyring -> env variable."""
    if config.api_key:
        return config.api_key
    vault_key = load_api_key_internal(config.provider.value)
    if vault_key:
        return vault_key
    import os

    from sentinux.config import ENV_API_KEY_MAP

    env_var = ENV_API_KEY_MAP.get(config.provider)
    return os.getenv(env_var, "") if env_var else ""


def _parse_iso_timestamp(raw: Any) -> float:
    """Parse an ISO-8601 timestamp or numeric UNIX epoch into seconds (0.0 if absent)."""
    if isinstance(raw, (int, float)) and raw > 0:
        return float(raw)
    if isinstance(raw, str) and raw.strip():
        txt = raw.strip()
        if txt.isdigit():
            return float(txt)
        try:
            return datetime.fromisoformat(txt.replace("Z", "+00:00")).timestamp()
        except ValueError:
            return 0.0
    return 0.0


def _extract_release_date(model_id: str) -> int:
    """Extract release date integer (YYYYMMDD) from model IDs like -2026-05-14, -20260514, or -2512."""
    # YYYY-MM-DD
    m = re.search(r"(20[2-3]\d)-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])", model_id)
    if m:
        return int(f"{m.group(1)}{m.group(2)}{m.group(3)}")
    # YYYYMMDD
    m = re.search(r"(?<!\d)(20[2-3]\d)(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])(?!\d)", model_id)
    if m:
        return int(f"{m.group(1)}{m.group(2)}{m.group(3)}")
    # MM-DD (e.g. gemini-2.5-pro-preview-05-06)
    m = re.search(r"-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])(?:\b|$)", model_id)
    if m:
        return int(f"2000{m.group(1)}{m.group(2)}")
    # YYMM (e.g. mistral-large-2512)
    m = re.search(r"-(2[3-9])(0[1-9]|1[0-2])(?:\b|$)", model_id)
    if m:
        return int(f"20{m.group(1)}{m.group(2)}01")
    return 0


def _extract_version_tuple(model_id: str) -> tuple[int, int, int]:
    """Extract primary semantic version (major, minor, patch) from a model ID."""
    low = model_id.lower()
    # Gemini: gemini-3.1-pro, gemini-2.5-flash, gemini-2.0-flash
    m = re.search(r"gemini-(\d+)(?:\.(\d+))?(?:\.(\d+))?", low)
    if m:
        return (int(m.group(1)), int(m.group(2) or 0), int(m.group(3) or 0))
    # OpenAI GPT: gpt-5.2, gpt-5, gpt-4.5, gpt-4.1, gpt-4o
    m = re.search(r"gpt-(\d+)(?:\.(\d+))?(?:\.(\d+))?", low)
    if m:
        return (int(m.group(1)), int(m.group(2) or 0), int(m.group(3) or 0))
    # OpenAI reasoning: o4-mini, o3, o1
    m = re.search(r"(?:^|/)o(\d+)(?:\.(\d+))?(?:-|$)", low)
    if m:
        return (int(m.group(1)), int(m.group(2) or 0), 0)
    # Anthropic Claude: claude-sonnet-4-6, claude-opus-4-5, claude-3-7-sonnet, claude-3-5-sonnet
    m = re.search(r"claude-(?:(?:opus|sonnet|haiku)-)?(\d+)[.-](\d+)", low)
    if m:
        return (int(m.group(1)), int(m.group(2)), 0)
    m = re.search(r"claude-(?:(?:opus|sonnet|haiku)-)?(\d+)(?:-|$)", low)
    if m:
        return (int(m.group(1)), 0, 0)
    # Generic version like llama3.3, qwen3, mistral-small-3.1
    m = re.search(r"(\d+)\.(\d+)(?:\.(\d+))?", low)
    if m:
        return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0))
    return (0, 0, 0)


def _is_non_chat_model(model_id: str) -> bool:
    low = model_id.lower()
    return any(tok in low for tok in NON_CHAT_TOKENS)


def list_ollama_models(base_url: str = "http://127.0.0.1:11434", timeout: float = 4.0) -> list[str]:
    """Query a local Ollama server for installed models, sorted newest modified/pulled first."""
    url = base_url.rstrip("/") + "/api/tags"
    try:
        with httpx.Client(timeout=timeout) as client:
            resp = client.get(url)
            resp.raise_for_status()
            data = resp.json()
            entries = [m for m in data.get("models", []) if isinstance(m, dict) and m.get("name")]
            entries.sort(
                key=lambda m: (
                    _parse_iso_timestamp(m.get("modified_at")),
                    _extract_version_tuple(str(m["name"])),
                ),
                reverse=True,
            )
            return list(dict.fromkeys(str(m["name"]) for m in entries))
    except Exception:
        return []


def _sort_openai_models_latest_first(items: list[dict[str, Any]]) -> list[str]:
    """Filter to chat/reasoning models and sort latest released first (created DESC, version DESC)."""
    chat_items = [it for it in items if not _is_non_chat_model(str(it["id"]))]
    candidates = chat_items or items

    def _key(it: dict[str, Any]) -> tuple[int, float, tuple[int, int, int], int, int, str]:
        mid = str(it["id"])
        low = mid.lower()
        is_flagship = 1 if low.startswith(("gpt-", "o1", "o3", "o4", "chatgpt-")) else 0
        created = _parse_iso_timestamp(it.get("created"))
        ver = _extract_version_tuple(mid)
        rel_date = _extract_release_date(mid)
        is_canonical = 1 if (rel_date == 0 and "preview" not in low) else 0
        return (is_flagship, created, ver, rel_date, is_canonical, mid)

    ordered = sorted(candidates, key=_key, reverse=True)
    return list(dict.fromkeys(str(it["id"]) for it in ordered))


def _sort_gemini_models_latest_first(names: list[str]) -> list[str]:
    """Sort Gemini generateContent models newest version & release first."""
    chat_names = [n for n in names if not _is_non_chat_model(n)]
    candidates = chat_names or names

    def _key(name: str) -> tuple[int, tuple[int, int, int], int, int, int, str]:
        low = name.lower()
        is_gemini = 1 if low.startswith("gemini-") else 0
        ver = _extract_version_tuple(name)
        rel_date = _extract_release_date(name)
        # Prefer stable/latest over experimental at identical version, and pro/flash over lite
        stability = 2 if ("latest" in low or ("exp" not in low and "preview" not in low)) else (1 if "preview" in low else 0)
        tier = 2 if "-pro" in low else (1 if "-flash" in low and "lite" not in low else 0)
        return (is_gemini, ver, rel_date, stability, tier, name)

    ordered = sorted(dict.fromkeys(candidates), key=_key, reverse=True)
    return ordered


def _sort_anthropic_models_latest_first(items: list[dict[str, Any]]) -> list[str]:
    """Sort Anthropic models latest released first (created_at DESC, version DESC, date DESC)."""
    def _key(it: dict[str, Any]) -> tuple[float, tuple[int, int, int], int, str]:
        mid = str(it["id"])
        created = _parse_iso_timestamp(it.get("created_at") or it.get("created"))
        ver = _extract_version_tuple(mid)
        rel_date = _extract_release_date(mid)
        return (created, ver, rel_date, mid)

    ordered = sorted(items, key=_key, reverse=True)
    return list(dict.fromkeys(str(it["id"]) for it in ordered))


def _sort_generic_compat_models_latest_first(
    items: list[dict[str, Any]],
    *,
    filter_chat: bool = True,
) -> list[str]:
    """Sort Mistral / OpenRouter / Custom models latest released first."""
    candidates = items
    if filter_chat:
        filtered = []
        for it in items:
            mid = str(it["id"])
            caps = it.get("capabilities")
            if isinstance(caps, dict) and caps.get("completion_chat") is False:
                continue
            if _is_non_chat_model(mid):
                continue
            filtered.append(it)
        if filtered:
            candidates = filtered

    has_timestamps = any(_parse_iso_timestamp(it.get("created")) > 0 for it in candidates)
    if not has_timestamps:
        ordered = sorted(
            candidates,
            key=lambda it: (
                1 if "latest" in str(it["id"]).lower() else 0,
                _extract_release_date(str(it["id"])),
                _extract_version_tuple(str(it["id"])),
                str(it["id"]),
            ),
            reverse=True,
        )
    else:
        ordered = sorted(
            candidates,
            key=lambda it: (
                _parse_iso_timestamp(it.get("created")),
                _extract_release_date(str(it["id"])),
                _extract_version_tuple(str(it["id"])),
                str(it["id"]),
            ),
            reverse=True,
        )
    return list(dict.fromkeys(str(it["id"]) for it in ordered))


def list_available_models(config: AIConfig, *, timeout: float = 10.0) -> tuple[list[str], str]:
    """Discover available models dynamically, ordered newest released first (`models[0]`)."""
    provider = config.provider
    if provider == AIProviderType.NONE:
        return [], t("ai_offline_mode")

    base_url = (config.base_url or DEFAULT_BASE_URLS.get(provider, "")).rstrip("/")
    api_key = _resolve_api_key(config)
    effective_cfg = AIConfig(
        provider=config.provider,
        model=config.model,
        base_url=base_url,
        api_key=api_key,
        auth_header_name=config.auth_header_name,
        auth_scheme=config.auth_scheme,
        extra_headers=dict(config.extra_headers),
    )

    if provider == AIProviderType.OLLAMA:
        models = list_ollama_models(base_url, timeout=timeout)
        if models:
            return models, t("ai_models_ollama_found", count=len(models))
        return [], t("ai_models_ollama_unreachable", url=base_url)

    if provider == AIProviderType.GEMINI:
        if not api_key:
            return [], t("ai_models_need_key", provider="Gemini")
        url = f"{base_url}/models"
        headers = {"x-goog-api-key": api_key, **config.extra_headers}
        try:
            with httpx.Client(timeout=timeout) as client:
                resp = client.get(url, headers=headers)
                if resp.status_code in (401, 403):
                    return [], t("ai_models_key_rejected", provider="Gemini")
                resp.raise_for_status()
                data = resp.json()
            raw_names: list[str] = []
            for item in data.get("models", []):
                methods = item.get("supportedGenerationMethods", [])
                if methods and "generateContent" not in methods:
                    continue
                name = str(item.get("name", ""))
                if name.startswith("models/"):
                    name = name[len("models/") :]
                if name:
                    raw_names.append(name)
            models = _sort_gemini_models_latest_first(raw_names)
            return models, t("ai_models_available", count=len(models), provider="Gemini")
        except Exception as exc:
            return [], t(
                "ai_models_fetch_err",
                provider="Gemini",
                err=redact_secrets_from_text(str(exc), [api_key]),
            )

    if provider == AIProviderType.ANTHROPIC:
        if not api_key:
            return [], t("ai_models_need_key", provider="Anthropic")
        url = f"{base_url}/models"
        headers = {
            "x-api-key": api_key,
            "anthropic-version": "2023-06-01",
            **config.extra_headers,
        }
        try:
            with httpx.Client(timeout=timeout) as client:
                resp = client.get(url, headers=headers)
                if resp.status_code in (401, 403):
                    return [], t("ai_models_key_rejected", provider="Anthropic")
                resp.raise_for_status()
                data = resp.json()
            raw_items = [it for it in data.get("data", []) if isinstance(it, dict) and it.get("id")]
            models = _sort_anthropic_models_latest_first(raw_items)
            return models, t("ai_models_available", count=len(models), provider="Anthropic")
        except Exception as exc:
            return [], t(
                "ai_models_fetch_err",
                provider="Anthropic",
                err=redact_secrets_from_text(str(exc), [api_key]),
            )

    if provider in OPENAI_COMPAT_PROVIDERS:
        if not effective_cfg.is_local and not api_key and not config.extra_headers:
            return [], t("ai_models_need_key", provider=provider.value)
        url = f"{base_url}/models"
        headers = _build_auth_headers(effective_cfg)
        try:
            with httpx.Client(timeout=timeout) as client:
                resp = client.get(url, headers=headers)
                if resp.status_code in (401, 403):
                    return [], t("ai_models_key_rejected", provider=provider.value)
                resp.raise_for_status()
                data = resp.json()
            raw_items = [it for it in data.get("data", []) if isinstance(it, dict) and it.get("id")]
            if provider == AIProviderType.OPENAI:
                models = _sort_openai_models_latest_first(raw_items)
            else:
                models = _sort_generic_compat_models_latest_first(
                    raw_items, filter_chat=(provider != AIProviderType.CUSTOM)
                )
            return models, t("ai_models_available", count=len(models), provider=provider.value)
        except Exception as exc:
            return [], t(
                "ai_models_fetch_err",
                provider=provider.value,
                err=redact_secrets_from_text(str(exc), [api_key]),
            )

    return [], t("ai_provider_unsupported", provider=provider.value)


def resolve_default_or_latest_model(config: AIConfig, *, timeout: float = 5.0) -> str:
    """Resolve the model to use: saved user preference -> latest released from API -> static fallback."""
    if config.provider == AIProviderType.NONE:
        return ""
    saved = get_saved_ai_model(config.provider)
    if saved:
        return saved
    models, _ = list_available_models(config, timeout=timeout)
    if models:
        return models[0]
    return config.model or DEFAULT_MODELS.get(config.provider, "")


def _build_auth_headers(config: AIConfig) -> dict[str, str]:
    headers: dict[str, str] = {"Content-Type": "application/json"}
    headers.update(config.extra_headers)
    if config.api_key:
        scheme = config.auth_scheme.strip()
        value = f"{scheme} {config.api_key}" if scheme else config.api_key
        headers[config.auth_header_name or "Authorization"] = value
    return headers


class AIClient:
    """Thin, transparent HTTP client supporting local and cloud LLM providers."""

    def __init__(self, config: AIConfig) -> None:
        self.config = config

    def chat(self, system_prompt: str, user_prompt: str) -> str:
        """Send a system + user prompt to the configured AI provider and return response text."""
        provider = self.config.provider
        if provider == AIProviderType.NONE:
            raise AIProviderError(t("ai_err_no_provider"))

        # Resolve API key in memory only (explicit -> OS keyring/encrypted vault -> env)
        if not self.config.api_key:
            self.config.api_key = _resolve_api_key(self.config)

        if not self.config.is_local:
            protected = get_all_stored_secrets_for_redaction()
            if self.config.api_key and self.config.api_key not in protected:
                protected.append(self.config.api_key)
            safe, block_reason = verify_safe_for_ai(user_prompt, extra_secrets=protected)
            if not safe:
                raise AIPrivacyBlockError(block_reason or t("ai_err_privacy_block"))

        model = self.config.model or DEFAULT_MODELS.get(provider, "")
        base_url = (self.config.base_url or DEFAULT_BASE_URLS.get(provider, "")).rstrip("/")

        if provider == AIProviderType.OLLAMA:
            return self._call_ollama(base_url, model, system_prompt, user_prompt)
        if provider in OPENAI_COMPAT_PROVIDERS:
            return self._call_openai_compat(base_url, model, system_prompt, user_prompt)
        if provider == AIProviderType.ANTHROPIC:
            return self._call_anthropic(base_url, model, system_prompt, user_prompt)
        if provider == AIProviderType.GEMINI:
            return self._call_gemini(base_url, model, system_prompt, user_prompt)

        raise AIProviderError(t("ai_provider_unsupported", provider=provider))

    def _call_ollama(self, base_url: str, model: str, system_prompt: str, user_prompt: str) -> str:
        url = f"{base_url}/api/chat"
        payload: dict[str, Any] = {
            "model": model,
            "stream": False,
            "options": {"temperature": self.config.temperature},
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
        headers = _build_auth_headers(self.config)
        try:
            with httpx.Client(timeout=self.config.timeout_seconds) as client:
                resp = client.post(url, json=payload, headers=headers)
                resp.raise_for_status()
                data = resp.json()
                return str(data.get("message", {}).get("content", "")).strip()
        except Exception as exc:
            safe_err = redact_secrets_from_text(str(exc), [self.config.api_key])
            raise AIProviderError(
                t("ai_err_call_failed", provider="Ollama", target=url, model=model, err=safe_err)
            ) from exc

    def _call_openai_compat(
        self, base_url: str, model: str, system_prompt: str, user_prompt: str
    ) -> str:
        if not self.config.is_local and not self.config.api_key and not self.config.extra_headers:
            raise AIProviderError(t("ai_err_missing_key", provider=self.config.provider.value))
        url = f"{base_url}/chat/completions"
        payload: dict[str, Any] = {
            "model": model,
            "temperature": self.config.temperature,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
        headers = _build_auth_headers(self.config)
        try:
            with httpx.Client(timeout=self.config.timeout_seconds) as client:
                resp = client.post(url, json=payload, headers=headers)
                resp.raise_for_status()
                data = resp.json()
                choices = data.get("choices", [])
                if not choices:
                    raise AIProviderError(t("ai_err_empty_reply", provider=self.config.provider.value))
                return str(choices[0]["message"]["content"]).strip()
        except AIProviderError:
            raise
        except Exception as exc:
            safe_err = redact_secrets_from_text(str(exc), [self.config.api_key])
            raise AIProviderError(
                t("ai_err_call_failed", provider="API", target=url, model=model, err=safe_err)
            ) from exc

    def _call_anthropic(
        self, base_url: str, model: str, system_prompt: str, user_prompt: str
    ) -> str:
        if not self.config.api_key:
            raise AIProviderError(t("ai_err_missing_key", provider="Anthropic (ANTHROPIC_API_KEY)"))
        url = f"{base_url}/messages"
        headers = {
            "Content-Type": "application/json",
            "x-api-key": self.config.api_key,
            "anthropic-version": "2023-06-01",
            **self.config.extra_headers,
        }
        payload = {
            "model": model,
            "max_tokens": 2048,
            "temperature": self.config.temperature,
            "system": system_prompt,
            "messages": [{"role": "user", "content": user_prompt}],
        }
        try:
            with httpx.Client(timeout=self.config.timeout_seconds) as client:
                resp = client.post(url, json=payload, headers=headers)
                resp.raise_for_status()
                data = resp.json()
                blocks = data.get("content", [])
                texts = [b.get("text", "") for b in blocks if b.get("type") == "text"]
                return "\n".join(texts).strip()
        except Exception as exc:
            safe_err = redact_secrets_from_text(str(exc), [self.config.api_key])
            raise AIProviderError(
                t("ai_err_call_failed", provider="Anthropic", target=url, model=model, err=safe_err)
            ) from exc

    def _call_gemini(
        self, base_url: str, model: str, system_prompt: str, user_prompt: str
    ) -> str:
        if not self.config.api_key:
            raise AIProviderError(t("ai_err_missing_key", provider="Gemini (GEMINI_API_KEY)"))
        url = f"{base_url}/models/{model}:generateContent"
        headers = {
            "Content-Type": "application/json",
            "x-goog-api-key": self.config.api_key,
            **self.config.extra_headers,
        }
        payload = {
            "system_instruction": {"parts": [{"text": system_prompt}]},
            "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
            "generationConfig": {"temperature": self.config.temperature},
        }
        try:
            with httpx.Client(timeout=self.config.timeout_seconds) as client:
                resp = client.post(url, json=payload, headers=headers)
                resp.raise_for_status()
                data = resp.json()
                candidates = data.get("candidates", [])
                if not candidates:
                    raise AIProviderError(t("ai_err_empty_reply", provider="Gemini"))
                parts = candidates[0].get("content", {}).get("parts", [])
                return "\n".join(p.get("text", "") for p in parts).strip()
        except AIProviderError:
            raise
        except Exception as exc:
            safe_err = redact_secrets_from_text(str(exc), [self.config.api_key])
            raise AIProviderError(
                t("ai_err_call_failed", provider="Gemini", target=url, model=model, err=safe_err)
            ) from exc


def test_ai_connection(config: AIConfig) -> tuple[bool, str]:
    """Quickly verify that an AI provider configuration is reachable and authenticated."""
    if config.provider == AIProviderType.NONE:
        return True, t("ai_offline_mode_detail")
    client = AIClient(config)
    try:
        reply = client.chat(
            "You are a connectivity test.",
            "Reply strictly with: OK",
        )
        return True, t("ai_conn_ok", provider=config.provider.value, model=config.model, reply=reply[:60])
    except Exception as exc:
        return False, str(exc)
