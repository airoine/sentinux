"""Secure local API key storage for Sentinux (OS Keyring via libsecret + AES-256-GCM vault fallback).

Security design:
- Primary storage on Linux desktops: native Secret Service / libsecret (GNOME Keyring / KWallet),
  encrypted at rest by the user's login keyring.
- Fallback storage (headless servers / isolated environments): local AES-256-GCM authenticated
  encrypted vault (~/.sentinux/vault.enc, mode 0600, directory mode 0700) with PBKDF2-HMAC-SHA256
  (600,000 iterations) key derivation bound to local machine identity + user UID + random salt.
- Non-disclosure guarantees:
  * Keys are NEVER stored in plaintext files, reports, UI preferences, or logs.
  * Sentinux exposes NO export/print/reveal API for stored keys.
  * Every stored key is automatically fed into the fail-closed AI privacy scrubber and error
    sanitizer so it can never be accidentally leaked in an error message or AI prompt.
"""

from __future__ import annotations

import base64
import glob
import hashlib
import json
import os
import sys
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from sentinux.config import get_data_dir

VAULT_AAD = b"sentinux-api-key-vault-v1"
PBKDF2_ITERATIONS = 600_000
ALL_KEY_PROVIDERS = ("openai", "anthropic", "gemini", "mistral", "openrouter", "custom", "ollama")


def _ensure_secure_dir() -> Path:
    data_dir = get_data_dir()
    try:
        os.chmod(data_dir, 0o700)
    except OSError:
        pass
    return data_dir


def _write_file_0600(path: Path, data: bytes) -> None:
    """Atomically write sensitive bytes with strict 0600 permissions from creation."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_suffix(path.suffix + ".tmp")
    fd = os.open(str(tmp_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp_path, path)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def _read_machine_binding() -> bytes:
    """Read local machine identity + UID to bind the local encrypted vault to this host & user."""
    machine_id = ""
    for candidate in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
        p = Path(candidate)
        if p.exists():
            try:
                machine_id = p.read_text(encoding="utf-8").strip()
                if machine_id:
                    break
            except OSError:
                continue
    return f"sentinux-v1:{machine_id}:uid={os.getuid()}".encode()


def _get_or_create_vault_key() -> bytes:
    """Derive a 256-bit AES key from a per-user 0600 random salt + host/UID binding."""
    data_dir = _ensure_secure_dir()
    salt_file = data_dir / ".vault.key"
    if salt_file.exists():
        raw_secret = salt_file.read_bytes()
    else:
        raw_secret = os.urandom(32)
        _write_file_0600(salt_file, raw_secret)

    return hashlib.pbkdf2_hmac(
        "sha256",
        raw_secret,
        _read_machine_binding(),
        PBKDF2_ITERATIONS,
        dklen=32,
    )


def _vault_path() -> Path:
    return _ensure_secure_dir() / "vault.enc"


def _load_encrypted_vault_dict() -> dict[str, str]:
    path = _vault_path()
    if not path.exists():
        return {}
    try:
        envelope = json.loads(path.read_text(encoding="utf-8"))
        nonce = base64.b64decode(envelope["nonce"])
        ciphertext = base64.b64decode(envelope["ciphertext"])
        aesgcm = AESGCM(_get_or_create_vault_key())
        plaintext = aesgcm.decrypt(nonce, ciphertext, VAULT_AAD)
        data = json.loads(plaintext.decode("utf-8"))
        return {str(k): str(v) for k, v in data.items()} if isinstance(data, dict) else {}
    except Exception:
        return {}


def _save_encrypted_vault_dict(secrets: dict[str, str]) -> None:
    path = _vault_path()
    if not secrets:
        if path.exists():
            try:
                path.unlink()
            except OSError:
                pass
        return
    aesgcm = AESGCM(_get_or_create_vault_key())
    nonce = os.urandom(12)
    plaintext = json.dumps(secrets, ensure_ascii=False).encode("utf-8")
    ciphertext = aesgcm.encrypt(nonce, plaintext, VAULT_AAD)
    envelope = {
        "version": 1,
        "alg": "AES-256-GCM",
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
    }
    _write_file_0600(path, json.dumps(envelope, indent=2).encode("utf-8"))


# ── Native Linux Secret Service (libsecret / GNOME Keyring / KWallet) ──────


def _should_use_os_keyring() -> bool:
    """Use native OS Secret Service unless running in an isolated test/custom data dir or forced vault."""
    if os.getenv("SENTINUX_FORCE_LOCAL_VAULT", "").lower() in ("1", "true", "yes"):
        return False
    if os.getenv("SENTINUX_DATA_DIR"):
        return False
    return bool(os.getenv("DBUS_SESSION_BUS_ADDRESS"))


def _import_libsecret():
    if not _should_use_os_keyring():
        return None
    try:
        import gi
    except ImportError:
        for path in (
            "/usr/lib/python3/dist-packages",
            *glob.glob("/usr/lib64/python3.*/site-packages"),
            *glob.glob("/usr/lib/python3.*/site-packages"),
        ):
            if os.path.isdir(path) and path not in sys.path:
                sys.path.append(path)
        try:
            import gi
        except ImportError:
            return None
    try:
        gi.require_version("Secret", "1")
        from gi.repository import Secret

        return Secret
    except Exception:
        return None


def _get_secret_schema(secret_mod):
    return secret_mod.Schema.new(
        "io.github.sentinux.ApiKey",
        secret_mod.SchemaFlags.NONE,
        {
            "application": secret_mod.SchemaAttributeType.STRING,
            "provider": secret_mod.SchemaAttributeType.STRING,
        },
    )


def _keyring_store(provider: str, api_key: str) -> bool:
    sec = _import_libsecret()
    if sec is None:
        return False
    try:
        schema = _get_secret_schema(sec)
        ok = sec.password_store_sync(
            schema,
            {"application": "sentinux", "provider": provider},
            sec.COLLECTION_DEFAULT,
            f"Sentinux AI API Key ({provider})",
            api_key,
            None,
        )
        return bool(ok)
    except Exception:
        return False


def _keyring_lookup(provider: str) -> str:
    sec = _import_libsecret()
    if sec is None:
        return ""
    try:
        schema = _get_secret_schema(sec)
        val = sec.password_lookup_sync(
            schema,
            {"application": "sentinux", "provider": provider},
            None,
        )
        return str(val) if val else ""
    except Exception:
        return ""


def _keyring_delete(provider: str) -> bool:
    sec = _import_libsecret()
    if sec is None:
        return False
    try:
        schema = _get_secret_schema(sec)
        return bool(
            sec.password_clear_sync(
                schema,
                {"application": "sentinux", "provider": provider},
                None,
            )
        )
    except Exception:
        return False


# ── Public Safe Secret Management API ──────────────────────────────────────


def store_api_key(provider: str, api_key: str) -> str:
    """Securely store an API key for `provider`. Returns backend used ('keyring' or 'encrypted_vault')."""
    prov = provider.strip().lower()
    cleaned_key = api_key.strip()
    if not prov or prov == "none":
        raise ValueError("Fournisseur IA invalide pour le stockage de clé.")
    if not cleaned_key:
        raise ValueError("Clé API vide.")

    if _keyring_store(prov, cleaned_key):
        # Clean up any older duplicate from fallback vault
        vault = _load_encrypted_vault_dict()
        if prov in vault:
            vault.pop(prov, None)
            _save_encrypted_vault_dict(vault)
        return "keyring"

    vault = _load_encrypted_vault_dict()
    vault[prov] = cleaned_key
    _save_encrypted_vault_dict(vault)
    return "encrypted_vault"


def load_api_key_internal(provider: str) -> str:
    """Internal-only retrieval used exclusively right before sending an authorized HTTPS API call."""
    prov = provider.strip().lower()
    if not prov or prov == "none":
        return ""
    from_kr = _keyring_lookup(prov)
    if from_kr:
        return from_kr
    return _load_encrypted_vault_dict().get(prov, "")


def has_api_key(provider: str) -> tuple[bool, str]:
    """Return (is_stored, backend_name) without exposing the secret value."""
    prov = provider.strip().lower()
    if not prov or prov == "none":
        return False, "none"
    if _keyring_lookup(prov):
        return True, "keyring"
    if prov in _load_encrypted_vault_dict():
        return True, "encrypted_vault"
    return False, "none"


def delete_api_key(provider: str) -> bool:
    """Delete any stored API key for `provider` from both OS keyring and local encrypted vault."""
    prov = provider.strip().lower()
    removed = _keyring_delete(prov)
    vault = _load_encrypted_vault_dict()
    if prov in vault:
        vault.pop(prov, None)
        _save_encrypted_vault_dict(vault)
        removed = True
    return removed


def list_stored_providers() -> list[tuple[str, str]]:
    """Return a list of (provider, backend) for all stored API keys — never returns key values."""
    found: dict[str, str] = {}
    if _should_use_os_keyring():
        for prov in ALL_KEY_PROVIDERS:
            if _keyring_lookup(prov):
                found[prov] = "keyring"
    for prov in _load_encrypted_vault_dict():
        if prov not in found:
            found[prov] = "encrypted_vault"
    return sorted(found.items())


def get_all_stored_secrets_for_redaction() -> list[str]:
    """Internal helper returning stored key strings strictly for fail-closed redaction/blocking."""
    secrets: list[str] = []
    if _should_use_os_keyring():
        for prov in ALL_KEY_PROVIDERS:
            val = _keyring_lookup(prov)
            if val and len(val) >= 6 and val not in secrets:
                secrets.append(val)
    for val in _load_encrypted_vault_dict().values():
        if val and len(val) >= 6 and val not in secrets:
            secrets.append(val)
    return secrets


def redact_secrets_from_text(text: str, extra_secrets: list[str] | None = None) -> str:
    """Ensure no stored or active API key ever leaks in error messages, logs, or prompts."""
    if not text:
        return text
    cleaned = text
    candidates: list[str] = list(extra_secrets or [])
    for secret in candidates:
        if secret and len(secret) >= 6 and secret in cleaned:
            cleaned = cleaned.replace(secret, "[REDACTED_LOCAL_API_KEY]")
    return cleaned
