"""Tests for multilingual i18n (EN, FR, ES, DE), system locale detection, and persistence."""

import pytest

from sentinux.i18n import (
    SUPPORTED_LANGUAGES,
    TRANSLATIONS,
    detect_system_language,
    get_active_language,
    normalize_lang_code,
    reset_active_language_cache,
    set_active_language,
    t,
)


@pytest.fixture(autouse=True)
def clean_lang_state(monkeypatch):
    reset_active_language_cache()
    for var in ("SENTINUX_LANGUAGE", "LC_ALL", "LC_MESSAGES", "LANGUAGE", "LANG"):
        monkeypatch.delenv(var, raising=False)
    yield
    reset_active_language_cache()


def test_all_four_languages_have_complete_translation_keys():
    assert set(SUPPORTED_LANGUAGES.keys()) == {"en", "fr", "es", "de"}
    en_keys = set(TRANSLATIONS["en"].keys())
    for code in ("fr", "es", "de"):
        missing = en_keys - set(TRANSLATIONS[code].keys())
        assert not missing, f"Missing keys in {code}: {missing}"


def test_normalize_and_system_locale_detection(monkeypatch):
    assert normalize_lang_code("fr_FR.UTF-8") == "fr"
    assert normalize_lang_code("de_DE.UTF-8") == "de"
    assert normalize_lang_code("es_ES.utf8") == "es"
    assert normalize_lang_code("en_US.UTF-8") == "en"
    assert normalize_lang_code("ja_JP.UTF-8") is None

    monkeypatch.setenv("LANG", "de_DE.UTF-8")
    assert detect_system_language() == "de"
    assert get_active_language() == "de"
    assert t("nav_dashboard") == "Übersicht"

    monkeypatch.setenv("LC_ALL", "es_MX.UTF-8")
    assert detect_system_language() == "es"
    assert t("nav_dashboard") == "Panel principal"

    # Unsupported locale falls back cleanly to English
    monkeypatch.setenv("LC_ALL", "it_IT.UTF-8")
    monkeypatch.setenv("LANG", "it_IT.UTF-8")
    monkeypatch.setattr("locale.getlocale", lambda: ("it_IT", "UTF-8"))
    assert detect_system_language() == "en"


def test_persisted_language_override_survives_cache_reset(monkeypatch):
    monkeypatch.setenv("LANG", "en_US.UTF-8")
    assert get_active_language() == "en"

    set_active_language("es", persist=True)
    assert t("btn_new_audit") == "Nueva auditoría"

    reset_active_language_cache()
    # Saved GUI preference wins over LANG
    assert get_active_language() == "es"
    assert t("btn_export_md") == "Exportar Markdown"


def test_audit_progress_and_ai_status_messages_follow_active_language():
    from sentinux.ai.provider import list_available_models, test_ai_connection
    from sentinux.audit_service import run_full_audit
    from sentinux.models import AIConfig, AIProviderType, AuditOptions, TargetConfig
    from tests.conftest import FakeExecutor

    set_active_language("en", persist=False)
    ok, msg = test_ai_connection(AIConfig(provider=AIProviderType.NONE))
    assert ok is True
    assert "Offline mode" in msg
    models, m_msg = list_available_models(AIConfig(provider=AIProviderType.OPENAI))
    assert models == []
    assert "Enter your openai API key" in m_msg

    steps_en: list[str] = []
    run_full_audit(
        TargetConfig(),
        AIConfig(provider=AIProviderType.NONE),
        AuditOptions(
            include_hardening=True,
            include_containers=False,
            include_hygiene=False,
            include_packages=False,
            include_cve_lookup=False,
            include_network=False,
            ask_ai=False,
            risk_acknowledged=True,
        ),
        executor=FakeExecutor(files={"/etc/os-release": 'ID=ubuntu\nPRETTY_NAME="Ubuntu 24.04"\n'}),
        progress_callback=lambda step, _pct: steps_en.append(step),
    )
    assert any("Analyzing system configuration" in s for s in steps_en)
    assert any("Audit completed." in s for s in steps_en)
    assert all("Analyse de la configuration" not in s for s in steps_en)

    set_active_language("de", persist=False)
    steps_de: list[str] = []
    run_full_audit(
        TargetConfig(),
        AIConfig(provider=AIProviderType.NONE),
        AuditOptions(
            include_hardening=True,
            include_containers=False,
            include_hygiene=False,
            include_packages=False,
            include_cve_lookup=False,
            include_network=False,
            ask_ai=False,
            risk_acknowledged=True,
        ),
        executor=FakeExecutor(files={"/etc/os-release": 'ID=ubuntu\nPRETTY_NAME="Ubuntu 24.04"\n'}),
        progress_callback=lambda step, _pct: steps_de.append(step),
    )
    assert any("Systemkonfiguration wird analysiert" in s for s in steps_de)
    assert any("Audit abgeschlossen." in s for s in steps_de)
