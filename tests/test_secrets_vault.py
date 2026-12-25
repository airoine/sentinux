"""Security tests for encrypted local API key vault and strict non-disclosure / anti-leak guards."""

import stat
from unittest.mock import patch

import pytest
from typer.testing import CliRunner

from sentinux.ai.analyzer import preview_ai_payload
from sentinux.ai.provider import AIClient, AIProviderError
from sentinux.ai.scrubber import AIPrivacyBlockError
from sentinux.cli import app as cli_app
from sentinux.models import AIConfig, AIProviderType, AuditReport, Finding, OSInfo, Severity
from sentinux.secrets_vault import (
    delete_api_key,
    has_api_key,
    list_stored_providers,
    load_api_key_internal,
    store_api_key,
)

runner = CliRunner()


def test_encrypted_vault_stores_ciphertext_with_0600_permissions(isolated_data_dir):
    secret = "custom-unique-api-secret-99887766"
    backend = store_api_key("gemini", secret)
    assert backend == "encrypted_vault"

    # Verify strict 0700 directory and 0600 vault file permissions
    vault_file = isolated_data_dir / "vault.enc"
    key_file = isolated_data_dir / ".vault.key"
    assert vault_file.exists()
    assert key_file.exists()
    assert stat.S_IMODE(isolated_data_dir.stat().st_mode) == 0o700
    assert stat.S_IMODE(vault_file.stat().st_mode) == 0o600
    assert stat.S_IMODE(key_file.stat().st_mode) == 0o600

    # Plaintext secret must NEVER appear anywhere on disk
    assert secret not in vault_file.read_text(encoding="utf-8")
    assert secret.encode() not in key_file.read_bytes()

    # Check lookup, listing (provider name only), and deletion
    assert has_api_key("gemini") == (True, "encrypted_vault")
    assert load_api_key_internal("gemini") == secret
    listed = list_stored_providers()
    assert listed == [("gemini", "encrypted_vault")]
    assert secret not in str(listed)

    assert delete_api_key("gemini") is True
    assert has_api_key("gemini") == (False, "none")
    assert not vault_file.exists()


def test_stored_api_key_is_never_leaked_in_ai_payload_or_errors():
    secret = "my-private-unusual-key-value-445566"
    store_api_key("openai", secret)

    # 1. Even if a finding accidentally contains the user's own stored key, scrubber redacts it
    report = AuditReport(
        os_info=OSInfo(distro_name="Ubuntu 24.04"),
        findings=[
            Finding(
                id="leak-test",
                category="network",
                severity=Severity.HIGH,
                title=f"Leak containing {secret}",
                summary="Test",
            )
        ],
    )
    scrub_rep = preview_ai_payload(
        report, AIConfig(provider=AIProviderType.OPENAI, privacy_scrub=True, strict_cloud_mode=True)
    )
    assert secret not in scrub_rep.scrubbed_text
    assert scrub_rep.redactions_by_category.get("vault_api_keys", 0) >= 1

    # 2. Fail-closed boundary blocks raw stored key inside any outbound cloud prompt
    client = AIClient(AIConfig(provider=AIProviderType.OPENAI, model="gpt-4o-mini"))
    with pytest.raises(AIPrivacyBlockError):
        client.chat("system", f"Please analyze this raw string: {secret}")

    # 3. HTTP errors echoing the API key are sanitized before surfacing
    with patch("httpx.Client.post", side_effect=RuntimeError(f"Connection failed using {secret}")):
        with pytest.raises(AIProviderError) as exc_info:
            client.chat("system", "Safe prompt without secrets")
        assert secret not in str(exc_info.value)
        assert "[REDACTED_LOCAL_API_KEY]" in str(exc_info.value)


def test_cli_key_status_and_delete_never_expose_secret():
    secret = "super-secret-token-never-print-12345"
    store_api_key("anthropic", secret)

    res = runner.invoke(cli_app, ["key-status"])
    assert res.exit_code == 0
    assert "anthropic" in res.stdout
    assert secret not in res.stdout

    del_res = runner.invoke(cli_app, ["key-delete", "anthropic"])
    assert del_res.exit_code == 0
    assert has_api_key("anthropic")[0] is False
