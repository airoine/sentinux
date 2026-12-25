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
