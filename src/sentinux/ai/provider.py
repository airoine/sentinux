"""Unified AI provider client supporting local servers (Ollama, llama.cpp, vLLM) and cloud APIs."""

from __future__ import annotations

from typing import Any

import httpx

from sentinux.ai.scrubber import AIPrivacyBlockError, verify_safe_for_ai
from sentinux.config import DEFAULT_BASE_URLS, DEFAULT_MODELS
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


def list_ollama_models(base_url: str = "http://127.0.0.1:11434", timeout: float = 4.0) -> list[str]:
    """Query a local Ollama server for available installed models."""
    url = base_url.rstrip("/") + "/api/tags"
    try:
        with httpx.Client(timeout=timeout) as client:
            resp = client.get(url)
            resp.raise_for_status()
            data = resp.json()
            return [m["name"] for m in data.get("models", []) if "name" in m]
    except Exception:
        return []


def _filter_openai_chat_models(model_ids: list[str]) -> list[str]:
    """Keep chat/reasoning models first and hide non-text endpoints (tts, whisper, dall-e, embeddings)."""
    excluded = ("embedding", "whisper", "tts", "dall-e", "moderation", "babbage", "davinci", "transcribe", "image")
    filtered = [m for m in model_ids if not any(tok in m.lower() for tok in excluded)]
    candidates = filtered or model_ids

    def _rank(mid: str) -> tuple[int, str]:
        low = mid.lower()
        if low.startswith(("gpt-5", "gpt-4.1", "gpt-4o")):
            return (0, low)
        if low.startswith(("o4", "o3", "o1")):
            return (1, low)
        if low.startswith("gpt-4"):
            return (2, low)
        return (3, low)

    return sorted(dict.fromkeys(candidates), key=_rank)


def list_available_models(config: AIConfig, *, timeout: float = 10.0) -> tuple[list[str], str]:
    """Discover available models dynamically using the configured provider, URL, and API key."""
    provider = config.provider
    if provider == AIProviderType.NONE:
        return [], "Mode hors-ligne sans IA."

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
            return models, f"{len(models)} modèle(s) Ollama local détecté(s)."
        return [], f"Aucun serveur Ollama joignable sur {base_url}."

    if provider == AIProviderType.GEMINI:
        if not api_key:
            return [], "Saisissez votre clé API Gemini (ou GEMINI_API_KEY) pour lister les modèles."
        url = f"{base_url}/models"
        headers = {"x-goog-api-key": api_key, **config.extra_headers}
        try:
            with httpx.Client(timeout=timeout) as client:
                resp = client.get(url, headers=headers)
                if resp.status_code in (401, 403):
                    return [], "Clé API Gemini refusée (401/403) — vérifiez votre clé."
                resp.raise_for_status()
                data = resp.json()
            models = []
            for item in data.get("models", []):
                methods = item.get("supportedGenerationMethods", [])
                if methods and "generateContent" not in methods:
                    continue
                name = str(item.get("name", ""))
                if name.startswith("models/"):
                    name = name[len("models/") :]
                if name:
                    models.append(name)
            models.sort(
                key=lambda m: (
                    0 if "gemini-2.5" in m else (1 if "gemini-2.0" in m else (2 if "gemini" in m else 3)),
                    m,
                )
            )
            models = list(dict.fromkeys(models))
            return models, f"{len(models)} modèle(s) Gemini disponible(s)."
        except Exception as exc:
            return [], f"Erreur récupération modèles Gemini : {redact_secrets_from_text(str(exc), [api_key])}"

    if provider == AIProviderType.ANTHROPIC:
        if not api_key:
            return [], "Saisissez votre clé API Anthropic (ou ANTHROPIC_API_KEY) pour lister les modèles."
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
                    return [], "Clé API Anthropic refusée (401/403) — vérifiez votre clé."
                resp.raise_for_status()
                data = resp.json()
            models = [str(item["id"]) for item in data.get("data", []) if "id" in item]
            return models, f"{len(models)} modèle(s) Anthropic disponible(s)."
        except Exception as exc:
            return [], f"Erreur récupération modèles Anthropic : {redact_secrets_from_text(str(exc), [api_key])}"

    if provider in OPENAI_COMPAT_PROVIDERS:
        if not effective_cfg.is_local and not api_key and not config.extra_headers:
            return [], f"Saisissez votre clé API {provider.value} pour récupérer les modèles disponibles."
        url = f"{base_url}/models"
        headers = _build_auth_headers(effective_cfg)
        try:
            with httpx.Client(timeout=timeout) as client:
                resp = client.get(url, headers=headers)
                if resp.status_code in (401, 403):
                    return [], f"Clé API {provider.value} refusée (401/403) — vérifiez votre clé."
                resp.raise_for_status()
                data = resp.json()
            raw_ids = [str(item["id"]) for item in data.get("data", []) if isinstance(item, dict) and "id" in item]
            if provider == AIProviderType.OPENAI:
                models = _filter_openai_chat_models(raw_ids)
            else:
                models = sorted(dict.fromkeys(raw_ids))
            return models, f"{len(models)} modèle(s) {provider.value} disponible(s)."
        except Exception as exc:
            return [], f"Erreur récupération modèles ({provider.value}) : {redact_secrets_from_text(str(exc), [api_key])}"

    return [], f"Fournisseur non supporté : {provider.value}"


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
            raise AIProviderError("Aucun fournisseur IA configuré (provider=none).")

        # Resolve API key in memory only (explicit -> OS keyring/encrypted vault -> env)
        if not self.config.api_key:
            self.config.api_key = _resolve_api_key(self.config)

        if not self.config.is_local:
            protected = get_all_stored_secrets_for_redaction()
            if self.config.api_key and self.config.api_key not in protected:
                protected.append(self.config.api_key)
            safe, block_reason = verify_safe_for_ai(user_prompt, extra_secrets=protected)
            if not safe:
                raise AIPrivacyBlockError(block_reason or "Secret détecté avant envoi vers l'IA cloud.")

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

        raise AIProviderError(f"Fournisseur IA non supporté : {provider}")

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
            raise AIProviderError(f"Erreur Ollama ({url}, modèle={model}) : {safe_err}") from exc

    def _call_openai_compat(
        self, base_url: str, model: str, system_prompt: str, user_prompt: str
    ) -> str:
        if not self.config.is_local and not self.config.api_key and not self.config.extra_headers:
            raise AIProviderError(
                f"Clé API ou en-tête d'authentification requis pour {self.config.provider.value}."
            )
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
                    raise AIProviderError("Réponse vide du fournisseur OpenAI-compatible.")
                return str(choices[0]["message"]["content"]).strip()
        except AIProviderError:
            raise
        except Exception as exc:
            safe_err = redact_secrets_from_text(str(exc), [self.config.api_key])
            raise AIProviderError(f"Erreur API ({url}, modèle={model}) : {safe_err}") from exc

    def _call_anthropic(
        self, base_url: str, model: str, system_prompt: str, user_prompt: str
    ) -> str:
        if not self.config.api_key:
            raise AIProviderError("Clé API Anthropic manquante (ANTHROPIC_API_KEY).")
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
            raise AIProviderError(f"Erreur Anthropic ({model}) : {safe_err}") from exc

    def _call_gemini(
        self, base_url: str, model: str, system_prompt: str, user_prompt: str
    ) -> str:
        if not self.config.api_key:
            raise AIProviderError("Clé API Gemini manquante (GEMINI_API_KEY).")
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
                    raise AIProviderError("Réponse vide de Gemini.")
                parts = candidates[0].get("content", {}).get("parts", [])
                return "\n".join(p.get("text", "") for p in parts).strip()
        except AIProviderError:
            raise
        except Exception as exc:
            safe_err = redact_secrets_from_text(str(exc), [self.config.api_key])
            raise AIProviderError(f"Erreur Gemini ({model}) : {safe_err}") from exc


def test_ai_connection(config: AIConfig) -> tuple[bool, str]:
    """Quickly verify that an AI provider configuration is reachable and authenticated."""
    if config.provider == AIProviderType.NONE:
        return True, "Mode hors-ligne sans IA (analyse déterministe uniquement)."
    client = AIClient(config)
    try:
        reply = client.chat(
            "You are a connectivity test.",
            "Reply strictly with: OK",
        )
        return True, f"Connexion réussie ({config.provider.value} / {config.model}) -> {reply[:60]}"
    except Exception as exc:
        return False, str(exc)
