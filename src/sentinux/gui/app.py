"""Sentinux Native GTK 4 Desktop Application — Multilingual (EN, FR, ES, DE)."""

from __future__ import annotations

import threading
from pathlib import Path

import gi

from sentinux import __version__
from sentinux.ai.analyzer import preview_ai_payload
from sentinux.ai.provider import list_available_models, test_ai_connection
from sentinux.audit_service import (
    acknowledge_report_finding,
    export_report_markdown,
    list_saved_reports,
    load_report,
    reset_report_finding,
    run_full_audit,
)
from sentinux.collectors.hardware import collect_hardware_info
from sentinux.config import (
    DEFAULT_BASE_URLS,
    DEFAULT_MODELS,
    clear_saved_ai_model_pref,
    get_saved_ai_base_url,
    get_saved_ai_model,
    get_saved_ai_provider,
    save_ai_base_url_pref,
    save_ai_model_pref,
    save_ai_provider_pref,
)
from sentinux.executors.base import SudoAuthError
from sentinux.executors.local import LocalExecutor
from sentinux.gui.widgets import (
    ScoreGauge,
    clear_box,
    make_check_button,
    make_code_expander,
    make_ellipsized_dropdown,
    make_empty_state,
    make_kpi_card,
    make_label,
    make_nav_button,
    make_page_header,
    make_pill,
)
from sentinux.i18n import (
    LANGUAGE_ORDER,
    SUPPORTED_LANGUAGES,
    get_active_language,
    load_ui_prefs,
    save_ui_prefs,
    set_active_language,
    t,
)
from sentinux.known_findings import load_known_store
from sentinux.models import (
    AIConfig,
    AIProviderType,
    AuditOptions,
    AuditReport,
    Finding,
    GeneratedScriptRecord,
    HardwareInfo,
    ScheduleConfig,
    Severity,
    TargetConfig,
    TargetMode,
)
from sentinux.scheduler import (
    disable_schedule,
    enable_schedule,
    get_schedule_status,
    load_schedule_config,
    run_scheduled_watch_audit,
    send_desktop_notification,
)
from sentinux.script_generator import generate_remediation_script, list_generated_scripts
from sentinux.secrets_vault import delete_api_key, has_api_key, store_api_key

gi.require_version("Gio", "2.0")
gi.require_version("Gtk", "4.0")
from gi.repository import Gdk, Gio, GLib, Gtk  # noqa: E402

PROVIDER_KEYS: list[tuple[AIProviderType, str]] = [
    (AIProviderType.OLLAMA, "prov_ollama"),
    (AIProviderType.CUSTOM, "prov_custom"),
    (AIProviderType.OPENAI, "prov_openai"),
    (AIProviderType.ANTHROPIC, "prov_anthropic"),
    (AIProviderType.GEMINI, "prov_gemini"),
    (AIProviderType.MISTRAL, "prov_mistral"),
    (AIProviderType.OPENROUTER, "prov_openrouter"),
    (AIProviderType.NONE, "prov_none"),
]

CAPTURE_KEYS: list[tuple[int, str]] = [
    (0, "cap_0"),
    (10, "cap_10"),
    (20, "cap_20"),
    (30, "cap_30"),
]

CADENCE_KEYS: list[tuple[str, str]] = [
    ("hourly", "cad_hourly"),
    ("daily", "cad_daily"),
    ("weekly", "cad_weekly"),
]

SEVERITY_FILTER_KEYS: list[tuple[str, str]] = [
    ("all", "filter_all"),
    ("critical", "filter_critical"),
    ("high", "filter_high"),
    ("medium", "filter_medium"),
    ("low", "filter_low"),
    ("known", "filter_known"),
]


class SentinuxWindow(Gtk.ApplicationWindow):
    """Native GNOME/Adwaita-styled GTK 4 window with live EN/FR/ES/DE switching."""

    def __init__(self, app: Gtk.Application) -> None:
        super().__init__(application=app, title=f"Sentinux v{__version__}")
        self.add_css_class("sentinux-window")
        self.set_resizable(True)
        self.set_default_size(1120, 740)

        key_ctrl = Gtk.EventControllerKey()
        key_ctrl.connect("key-pressed", self._on_window_key_pressed)
        self.add_controller(key_ctrl)

        self._lang: str = get_active_language()
        set_active_language(self._lang, persist=False)
        self._light_mode: bool = bool(load_ui_prefs().get("light_mode", False))
        self._current_page: str = "scan"

        self.current_report: AuditReport | None = None
        self.selected_findings: set[str] = set()
        self._finding_checkboxes: dict[str, Gtk.CheckButton] = {}
        self._nav_buttons: dict[str, Gtk.Button] = {}
        self._nav_badges: dict[str, Gtk.Label] = {}
        self._filter_chips: dict[str, Gtk.Button] = {}
        self._active_severity_filter = "all"
        self._log_filter_chips: dict[str, Gtk.Button] = {}
        self._active_log_filter = "all"
        self._audit_running = False
        self._available_models: list[str] = []
        self._syncing_provider_dd = False
        self._syncing_model_dd = False
        self._syncing_lang_dd = False
        self._last_model_fetch_key: tuple[str, str, str] | None = None
        self.local_hardware: HardwareInfo | None = None
        self._hardware_view_mode: str = "local"

        self._load_css()
        self._build_ui(auto_fetch_models=True)

        # Auto-load latest saved report if present, and fetch local PC hardware immediately
        saved = list_saved_reports()
        if saved:
            self.render_report(saved[0])
            self._navigate("dashboard")
        else:
            self._navigate("scan")
        self._load_local_hardware_async()

    def _build_ui(self, *, auto_fetch_models: bool = False) -> None:
        self._nav_buttons.clear()
        self._nav_badges.clear()
        self._filter_chips.clear()
        self._log_filter_chips.clear()
        self._finding_checkboxes.clear()

        self._build_headerbar()
        self._build_shell()
        self._apply_theme(self._light_mode, save=False)
        self._on_provider_changed(auto_fetch=auto_fetch_models, save_pref=False)
        self._refresh_known_view()
        self._refresh_monitoring_view()
        self._refresh_privacy_history_view()

    def _capture_form_state(self) -> dict:
        return {
            "is_ssh": self.rb_ssh.get_active(),
            "ssh_host": self.entry_ssh_host.get_text(),
            "ssh_user": self.entry_ssh_user.get_text(),
            "ssh_port": self.spin_ssh_port.get_value(),
            "ssh_key": self.entry_ssh_key.get_text(),
            "ssh_pass": self.entry_ssh_pass.get_text(),
            "sudo": self.chk_sudo.get_active(),
            "sudo_pass": self.entry_sudo_pass.get_text(),
            "hardening": self.chk_hardening.get_active(),
            "containers": self.chk_containers.get_active(),
            "hygiene": self.chk_hygiene.get_active(),
            "packages": self.chk_packages.get_active(),
            "cve": self.chk_cve.get_active(),
            "network": self.chk_network.get_active(),
            "deep_scan": self.chk_deep_scan.get_active(),
            "capture_idx": self.dd_capture.get_selected(),
            "provider_idx": self.dd_provider.get_selected(),
            "ai_url": self.entry_ai_url.get_text(),
            "ai_key": self.entry_ai_key.get_text(),
            "remember_key": self.chk_remember_key.get_active(),
            "ai_model": self._selected_model(),
            "ai_models_list": list(self._available_models),
            "auth_header": self.entry_auth_header.get_text(),
            "auth_scheme": self.entry_auth_scheme.get_text(),
            "scrub": self.chk_ai_scrub.get_active(),
            "strict_cloud": self.chk_strict_cloud.get_active(),
            "risk_ack": self.chk_risk_ack.get_active(),
            "prefer_ai_fix": self.chk_prefer_ai_fix.get_active(),
            "search_query": self.search_findings.get_text(),
            "log_search": self.search_log.get_text(),
        }

    def _restore_form_state(self, st: dict) -> None:
        self.rb_ssh.set_active(st["is_ssh"])
        self.rb_local.set_active(not st["is_ssh"])
        self.ssh_box.set_visible(st["is_ssh"])
        self.entry_ssh_host.set_text(st["ssh_host"])
        self.entry_ssh_user.set_text(st["ssh_user"])
        self.spin_ssh_port.set_value(st["ssh_port"])
        self.entry_ssh_key.set_text(st["ssh_key"])
        self.entry_ssh_pass.set_text(st["ssh_pass"])
        self.chk_sudo.set_active(st["sudo"])
        self.entry_sudo_pass.set_visible(st["sudo"])
        self.entry_sudo_pass.set_text(st["sudo_pass"])
        self.chk_hardening.set_active(st["hardening"])
        self.chk_containers.set_active(st.get("containers", True))
        self.chk_hygiene.set_active(st.get("hygiene", True))
        self.chk_packages.set_active(st["packages"])
        self.chk_cve.set_active(st["cve"])
        self.chk_network.set_active(st["network"])
        self.chk_deep_scan.set_active(st.get("deep_scan", False))
        self.dd_capture.set_selected(st["capture_idx"])
        self._syncing_provider_dd = True
        try:
            self.dd_provider.set_selected(st["provider_idx"])
        finally:
            self._syncing_provider_dd = False
        self._on_provider_changed(auto_fetch=False, save_pref=False)
        self.entry_ai_url.set_text(st["ai_url"])
        self.entry_ai_key.set_text(st["ai_key"])
        self.chk_remember_key.set_active(st.get("remember_key", True))
        self._refresh_key_vault_status()
        if st["ai_models_list"]:
            self._set_model_choices(st["ai_models_list"], select_model=st["ai_model"])
        elif st["ai_model"]:
            self._set_model_choices([st["ai_model"]], select_model=st["ai_model"])
        self.entry_auth_header.set_text(st["auth_header"])
        self.entry_auth_scheme.set_text(st["auth_scheme"])
        self.chk_ai_scrub.set_active(st["scrub"])
        self.chk_strict_cloud.set_active(st["strict_cloud"])
        self.chk_risk_ack.set_active(st["risk_ack"])
        self._update_launch_sensitivity()
        self.chk_prefer_ai_fix.set_active(st["prefer_ai_fix"])
        self.search_findings.set_text(st["search_query"])
        self.search_log.set_text(st.get("log_search", ""))

    def _on_window_key_pressed(self, _ctrl, keyval: int, _keycode: int, _state) -> bool:
        if keyval == Gdk.KEY_F11:
            if self.is_fullscreen():
                self.unfullscreen()
            else:
                self.fullscreen()
            return True
        return False

    def _on_language_changed(self, *_args) -> None:
        if self._syncing_lang_dd:
            return
        idx = self.dd_lang.get_selected()
        if not (0 <= idx < len(LANGUAGE_ORDER)):
            return
        new_lang = LANGUAGE_ORDER[idx]
        if new_lang == self._lang:
            return
        self.set_language(new_lang, persist=True)

    def set_language(self, lang_code: str, *, persist: bool = True) -> None:
        """Live-switch the entire desktop interface to EN, FR, ES, or DE without losing state."""
        form_state = self._capture_form_state()
        saved_page = self._current_page
        saved_selected = set(self.selected_findings)
        saved_filter = self._active_severity_filter
        saved_log_filter = self._active_log_filter
        saved_report = self.current_report

        self._lang = set_active_language(lang_code, persist=persist)
        self._build_ui()
        self._restore_form_state(form_state)

        self._active_severity_filter = saved_filter
        for k, chip in self._filter_chips.items():
            if k == saved_filter:
                chip.add_css_class("chip-active")
            else:
                chip.remove_css_class("chip-active")
        self._active_log_filter = saved_log_filter
        for k, chip in self._log_filter_chips.items():
            if k == saved_log_filter:
                chip.add_css_class("chip-active")
            else:
                chip.remove_css_class("chip-active")

        if saved_report is not None:
            self.render_report(saved_report)
            self.selected_findings = saved_selected
            self._apply_findings_filter()
            self._update_selection_controls()
        else:
            self._update_dashboard_hw_strip()
            self._render_hardware_view()

        self._navigate(saved_page)

    def _apply_theme(self, light: bool, *, save: bool = True) -> None:
        self._light_mode = light
        settings = Gtk.Settings.get_default()
        if settings is not None:
            settings.set_property("gtk-application-prefer-dark-theme", not light)
        if light:
            self.add_css_class("sentinux-light")
            self.btn_theme.set_label(t("btn_dark_mode"))
        else:
            self.remove_css_class("sentinux-light")
            self.btn_theme.set_label(t("btn_light_mode"))
        if hasattr(self, "score_gauge"):
            self.score_gauge.set_light_mode(light)
        if save:
            save_ui_prefs({"light_mode": light})

    def _on_toggle_theme(self, *_args) -> None:
        self._apply_theme(not self._light_mode, save=True)

    def _load_css(self) -> None:
        css_path = Path(__file__).parent / "styles.css"
        if css_path.exists():
            provider = Gtk.CssProvider()
            provider.load_from_path(str(css_path))
            display = Gdk.Display.get_default()
            if display is not None:
                Gtk.StyleContext.add_provider_for_display(
                    display, provider, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION
                )

    def _build_headerbar(self) -> None:
        hb = Gtk.HeaderBar()
        hb.add_css_class("sentinux-header")
        hb.set_show_title_buttons(True)

        self.header_title_lbl = make_label(t("header_default"), ellipsize=True, css_classes=["card-title"])
        hb.set_title_widget(self.header_title_lbl)

        self.btn_export_md = Gtk.Button(label=t("btn_export_md"))
        self.btn_export_md.add_css_class("btn-ghost")
        self.btn_export_md.set_sensitive(self.current_report is not None)
        self.btn_export_md.connect("clicked", self._on_export_markdown)
        hb.pack_end(self.btn_export_md)

        self.btn_theme = Gtk.Button(label=t("btn_light_mode"))
        self.btn_theme.add_css_class("btn-ghost")
        self.btn_theme.connect("clicked", self._on_toggle_theme)
        hb.pack_end(self.btn_theme)

        # Live language selector (English / Français / Español / Deutsch)
        self._syncing_lang_dd = True
        self.dd_lang = Gtk.DropDown.new_from_strings([SUPPORTED_LANGUAGES[c] for c in LANGUAGE_ORDER])
        self.dd_lang.set_selected(LANGUAGE_ORDER.index(self._lang) if self._lang in LANGUAGE_ORDER else 0)
        self.dd_lang.connect("notify::selected", self._on_language_changed)
        self._syncing_lang_dd = False
        hb.pack_end(self.dd_lang)

        self.set_titlebar(hb)

    def _build_shell(self) -> None:
        root = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=0)
        root.append(self._build_nav_rail())

        right_col = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)
        right_col.set_hexpand(True)
        right_col.set_vexpand(True)

        self.progress_banner = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        self.progress_banner.add_css_class("card")
        self.progress_banner.set_margin_top(14)
        self.progress_banner.set_margin_start(24)
        self.progress_banner.set_margin_end(24)
        self.progress_label = make_label(t("msg_progress_init"), css_classes=["card-title"])
        self.progress_bar = Gtk.ProgressBar()
        self.progress_banner.append(self.progress_label)
        self.progress_banner.append(self.progress_bar)
        self.progress_banner.set_visible(self._audit_running)
        right_col.append(self.progress_banner)

        self.stack = Gtk.Stack()
        self.stack.set_transition_type(Gtk.StackTransitionType.CROSSFADE)
        self.stack.set_transition_duration(140)
        self.stack.set_hhomogeneous(False)
        self.stack.set_vhomogeneous(False)
        self.stack.set_vexpand(True)
        self.stack.set_hexpand(True)

        self.stack.add_named(self._wrap_scroll(self._build_dashboard_page()), "dashboard")
        self.stack.add_named(self._wrap_scroll(self._build_hardware_page()), "hardware")
        self.stack.add_named(self._wrap_scroll(self._build_scan_page()), "scan")
        self.stack.add_named(self._wrap_scroll(self._build_findings_page()), "findings")
        self.stack.add_named(self._wrap_scroll(self._build_network_page()), "network")
        self.stack.add_named(self._wrap_scroll(self._build_cves_page()), "cves")
        self.stack.add_named(self._wrap_scroll(self._build_log_page()), "log")
        self.stack.add_named(self._wrap_scroll(self._build_known_page()), "known")
        self.stack.add_named(self._wrap_scroll(self._build_monitoring_page()), "monitoring")
        self.stack.add_named(self._wrap_scroll(self._build_privacy_history_page()), "privacy")

        right_col.append(self.stack)
        root.append(right_col)
        self.set_child(root)

    def _wrap_scroll(self, child: Gtk.Widget) -> Gtk.ScrolledWindow:
        sc = Gtk.ScrolledWindow()
        sc.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.AUTOMATIC)
        sc.set_propagate_natural_width(False)
        sc.set_propagate_natural_height(False)
        sc.set_min_content_width(280)
        sc.set_vexpand(True)
        sc.set_hexpand(True)
        sc.set_child(child)
        return sc

    # ── Left Navigation Rail ───────────────────────────────────────────────

    def _build_nav_rail(self) -> Gtk.Widget:
        rail_scroll = Gtk.ScrolledWindow()
        rail_scroll.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        rail_scroll.set_propagate_natural_height(False)
        rail_scroll.set_hexpand(False)
        rail_scroll.set_size_request(246, -1)

        rail = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        rail.set_hexpand(False)
        rail.add_css_class("nav-rail")

        brand_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        brand_row.set_margin_bottom(10)
        icon_path = Path(__file__).resolve().parents[3] / "packaging" / "assets" / "sentinux.svg"
        if not icon_path.exists():
            icon_path = Path("/usr/share/icons/hicolor/scalable/apps/sentinux.svg")
        if icon_path.exists():
            logo = Gtk.Image.new_from_file(str(icon_path))
            logo.set_pixel_size(34)
        else:
            logo = Gtk.Image.new_from_icon_name("security-high-symbolic")
            logo.set_pixel_size(28)
        brand_txt = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)
        brand_txt.append(make_label("Sentinux", wrap=False, css_classes=["brand-title"]))
        brand_txt.append(make_label(t("app_subtitle", version=__version__), wrap=False, css_classes=["brand-sub"]))
        brand_row.append(logo)
        brand_row.append(brand_txt)
        rail.append(brand_row)

        cta = Gtk.Button(label=t("btn_new_audit"))
        cta.add_css_class("nav-cta")
        cta.set_margin_bottom(8)
        cta.connect("clicked", lambda *_: self._navigate("scan"))
        rail.append(cta)

        rail.append(make_label(t("nav_sec_analysis"), wrap=False, css_classes=["nav-section-label"]))
        nav_specs = [
            ("dashboard", "go-home-symbolic", t("nav_dashboard"), False),
            ("hardware", "computer-symbolic", t("nav_hardware"), False),
            ("scan", "system-search-symbolic", t("nav_scan"), False),
            ("findings", "security-high-symbolic", t("nav_findings"), True),
            ("network", "network-transmit-receive-symbolic", t("nav_network"), True),
            ("cves", "package-x-generic-symbolic", t("nav_cves"), True),
            ("log", "utilities-terminal-symbolic", t("nav_log"), True),
        ]
        for key, icon, text, has_badge in nav_specs:
            btn, badge = make_nav_button(icon, text, show_badge=has_badge)
            btn.connect("clicked", lambda _b, k=key: self._navigate(k))
            self._nav_buttons[key] = btn
            if badge is not None:
                self._nav_badges[key] = badge
            rail.append(btn)

        rail.append(make_label(t("nav_sec_governance"), wrap=False, css_classes=["nav-section-label"]))
        gov_specs = [
            ("known", "emblem-ok-symbolic", t("nav_known"), True),
            ("monitoring", "alarm-symbolic", t("nav_monitoring"), True),
            ("privacy", "channel-secure-symbolic", t("nav_privacy"), False),
        ]
        for key, icon, text, has_badge in gov_specs:
            btn, badge = make_nav_button(icon, text, show_badge=has_badge)
            btn.connect("clicked", lambda _b, k=key: self._navigate(k))
            self._nav_buttons[key] = btn
            if badge is not None:
                self._nav_badges[key] = badge
            rail.append(btn)

        spacer = Gtk.Box()
        spacer.set_vexpand(True)
        rail.append(spacer)

        status_card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        status_card.add_css_class("rail-status-card")
        self.rail_target_lbl = make_label(t("rail_target_none"), css_classes=["dim-text"])
        self.rail_shield_lbl = make_label(t("rail_shield_cloud"), css_classes=["dim-text"])
        status_card.append(self.rail_target_lbl)
        status_card.append(self.rail_shield_lbl)
        rail.append(status_card)
        rail_scroll.set_child(rail)
        return rail_scroll

    def _navigate(self, page_key: str) -> None:
        self._current_page = page_key
        self.stack.set_visible_child_name(page_key)
        for key, btn in self._nav_buttons.items():
            if key == page_key:
                btn.add_css_class("nav-active")
            else:
                btn.remove_css_class("nav-active")
        if page_key == "known":
            self._refresh_known_view()
        elif page_key == "monitoring":
            self._refresh_monitoring_view()
        elif page_key == "privacy":
            self._refresh_privacy_history_view()
        elif page_key == "hardware":
            self._render_hardware_view()

    def _set_nav_badge(self, key: str, count: int, *, alert: bool = False, ok: bool = False) -> None:
        badge = self._nav_badges.get(key)
        if not badge:
            return
        badge.set_text(str(count))
        badge.set_visible(count > 0)
        badge.remove_css_class("nav-badge-alert")
        badge.remove_css_class("nav-badge-ok")
        if alert and count > 0:
            badge.add_css_class("nav-badge-alert")
        elif ok and count > 0:
            badge.add_css_class("nav-badge-ok")

    # ── PAGE 1: Dashboard ──────────────────────────────────────────────────

    def _build_dashboard_page(self) -> Gtk.Widget:
        page = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=16)
        page.add_css_class("page-container")

        hero = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=24)
        hero.add_css_class("card")

        self.score_gauge = ScoreGauge(size=148)
        hero.append(self.score_gauge)

        hero_info = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        hero_info.set_hexpand(True)
        hero_info.set_valign(Gtk.Align.CENTER)

        self.dash_title = make_label(t("dash_no_audit"), css_classes=["page-title"])
        self.dash_subtitle = make_label(t("dash_no_audit_sub"), css_classes=["page-subtitle"])
        self.dash_os_pills = Gtk.FlowBox()
        self.dash_os_pills.set_selection_mode(Gtk.SelectionMode.NONE)
        self.dash_os_pills.set_row_spacing(6)
        self.dash_os_pills.set_column_spacing(6)

        hero_actions = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        hero_actions.set_margin_top(6)
        btn_new = Gtk.Button(label=t("dash_btn_new"))
        btn_new.add_css_class("nav-cta")
        btn_new.connect("clicked", lambda *_: self._navigate("scan"))
        btn_see_findings = Gtk.Button(label=t("dash_btn_findings"))
        btn_see_findings.add_css_class("btn-secondary")
        btn_see_findings.connect("clicked", lambda *_: self._navigate("findings"))
        self.btn_dash_log = Gtk.Button(label=t("dash_btn_log", count=0))
        self.btn_dash_log.add_css_class("btn-ghost")
        self.btn_dash_log.set_visible(False)
        self.btn_dash_log.connect("clicked", lambda *_: self._navigate("log"))
        hero_actions.append(btn_new)
        hero_actions.append(btn_see_findings)
        hero_actions.append(self.btn_dash_log)

        hero_info.append(self.dash_title)
        hero_info.append(self.dash_subtitle)
        hero_info.append(make_label(t("score_scale_legend"), css_classes=["dim-text"]))
        hero_info.append(self.dash_os_pills)
        hero_info.append(hero_actions)
        hero.append(hero_info)
        page.append(hero)

        kpi_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
        kpi_row.set_homogeneous(True)
        c1, self.kpi_crit_high = make_kpi_card(t("kpi_crit_high"), "--", "kpi-red")
        c2, self.kpi_known = make_kpi_card(t("kpi_known"), "--", "kpi-green")
        c3, self.kpi_exposed = make_kpi_card(t("kpi_exposed"), "--", "kpi-cyan")
        c4, self.kpi_leaks = make_kpi_card(t("kpi_leaks"), "--", "kpi-orange")
        for c in (c1, c2, c3, c4):
            kpi_row.append(c)
        page.append(kpi_row)

        self.dash_hw_card = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
        self.dash_hw_card.add_css_class("card-subtle")
        self.dash_hw_label = make_label(t("dash_hw_loading"), css_classes=["dim-text"])
        self.dash_hw_label.set_hexpand(True)
        btn_hw_details = Gtk.Button(label=t("dash_btn_hw_details"))
        btn_hw_details.add_css_class("btn-ghost")
        btn_hw_details.connect("clicked", lambda *_: self._navigate("hardware"))
        self.dash_hw_card.append(self.dash_hw_label)
        self.dash_hw_card.append(btn_hw_details)
        page.append(self.dash_hw_card)

        self.dash_diff_card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        self.dash_diff_card.add_css_class("card")
        self.dash_diff_card.set_visible(False)
        page.append(self.dash_diff_card)

        self.dash_ai_card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        self.dash_ai_card.add_css_class("card-ai")
        self.dash_ai_card.set_visible(False)
        page.append(self.dash_ai_card)

        self.dash_highlights_card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        self.dash_highlights_card.add_css_class("card")
        self.dash_highlights_card.append(make_label(t("dash_highlights_title"), css_classes=["card-title"]))
        self.dash_highlights_card.append(make_label(t("dash_highlights_empty"), css_classes=["dim-text"]))
        page.append(self.dash_highlights_card)
        return page

    # ── PAGE 1B: Hardware Specifications ───────────────────────────────────

    def _build_hardware_page(self) -> Gtk.Widget:
        page = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=16)
        page.add_css_class("page-container")

        top = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
        hdr = make_page_header(t("hw_title"), t("hw_subtitle"))
        hdr.set_hexpand(True)
        top.append(hdr)

        controls = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        controls.set_valign(Gtk.Align.CENTER)
        self.btn_hw_local = Gtk.Button(label=t("hw_btn_local"))
        self.btn_hw_local.add_css_class("filter-chip")
        if self._hardware_view_mode == "local":
            self.btn_hw_local.add_css_class("chip-active")
        self.btn_hw_local.connect("clicked", lambda *_: self._switch_hardware_source("local"))

        self.btn_hw_audited = Gtk.Button(label=t("hw_btn_audited"))
        self.btn_hw_audited.add_css_class("filter-chip")
        if self._hardware_view_mode == "audited":
            self.btn_hw_audited.add_css_class("chip-active")
        self.btn_hw_audited.set_visible(False)
        self.btn_hw_audited.connect("clicked", lambda *_: self._switch_hardware_source("audited"))

        self.btn_hw_refresh = Gtk.Button(label=t("hw_btn_refresh"))
        self.btn_hw_refresh.add_css_class("btn-secondary")
        self.btn_hw_refresh.connect("clicked", lambda *_: self._load_local_hardware_async(use_sudo=False))

        controls.append(self.btn_hw_local)
        controls.append(self.btn_hw_audited)
        controls.append(self.btn_hw_refresh)
        top.append(controls)
        page.append(top)

        self.hw_content_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=14)
        self.hw_content_box.append(make_empty_state("computer-symbolic", t("hw_loading_title"), t("hw_loading_desc")))
        page.append(self.hw_content_box)
        return page

    def _switch_hardware_source(self, mode: str) -> None:
        self._hardware_view_mode = mode
        if mode == "local":
            self.btn_hw_local.add_css_class("chip-active")
            self.btn_hw_audited.remove_css_class("chip-active")
        else:
            self.btn_hw_audited.add_css_class("chip-active")
            self.btn_hw_local.remove_css_class("chip-active")
        self._render_hardware_view()

    def _load_local_hardware_async(self, *, use_sudo: bool = False) -> None:
        self.btn_hw_refresh.set_sensitive(False)

        def _worker() -> None:
            with LocalExecutor(use_sudo=use_sudo) as executor:
                hw = collect_hardware_info(executor)

            def _done() -> bool:
                self.local_hardware = hw
                self.btn_hw_refresh.set_sensitive(True)
                self._update_dashboard_hw_strip()
                self._render_hardware_view()
                return False

            GLib.idle_add(_done)

        threading.Thread(target=_worker, daemon=True).start()

    def _update_dashboard_hw_strip(self) -> None:
        hw = (self.current_report.hardware if self.current_report and self.current_report.hardware else self.local_hardware)
        if not hw:
            return
        machine = " ".join(x for x in (hw.vendor, hw.product_version or hw.model_name) if x) or hw.hostname
        speed = f"{hw.cpu_max_mhz / 1000:.2f} GHz" if hw.cpu_max_mhz else (f"{hw.cpu_cur_mhz / 1000:.2f} GHz" if hw.cpu_cur_mhz else "?")
        disk_str = ", ".join(f"{d.disk_type} {d.size_gb} GB" for d in hw.disks[:2]) or "?"
        ram_extra = f" {hw.ram_type}" if hw.ram_type else ""
        self.dash_hw_label.set_text(
            f"{machine}  ·  BIOS {hw.bios_version or '?'} ({hw.bios_date or '?'})  ·  "
            f"{hw.cpu_model or 'CPU'} ({hw.cpu_cores}C/{hw.cpu_threads}T, {speed})  ·  "
            f"{hw.ram_total_gb} GB RAM{ram_extra}  ·  {disk_str}"
        )

    def _make_spec_row(self, key: str, value: str, *, pill_variant: str = "") -> Gtk.Box:
        row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        row.add_css_class("data-row")
        k_lbl = make_label(key, wrap=True, css_classes=["dim-text"])
        k_lbl.set_size_request(135, -1)
        row.append(k_lbl)
        if pill_variant:
            row.append(make_pill(value or "-", pill_variant))
        else:
            v_lbl = make_label(value or "-", css_classes=["body-text"], selectable=True)
            v_lbl.set_hexpand(True)
            row.append(v_lbl)
        return row

    def _render_hardware_view(self) -> None:
        clear_box(self.hw_content_box)
        has_audited_hw = bool(self.current_report and self.current_report.hardware)
        self.btn_hw_audited.set_visible(has_audited_hw)
        if has_audited_hw and self.current_report:
            self.btn_hw_audited.set_label(t("hw_btn_audited_fmt", target=self.current_report.target_label))

        hw = (
            self.current_report.hardware
            if (self._hardware_view_mode == "audited" and has_audited_hw and self.current_report)
            else self.local_hardware
        )
        if not hw:
            self.hw_content_box.append(make_empty_state("computer-symbolic", t("hw_loading_title"), t("hw_loading_desc")))
            return

        top_cols = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=14)
        top_cols.set_homogeneous(True)

        bios_card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        bios_card.add_css_class("card")
        bios_card.append(make_label(t("hw_card_bios"), css_classes=["card-title"]))
        if hw.vendor and hw.model_name and hw.model_name.lower().startswith(hw.vendor.lower()):
            machine_full = hw.model_name
        else:
            machine_full = " ".join(
                x for x in (hw.vendor, hw.product_version, f"({hw.model_name})" if hw.model_name else "") if x
            )
        bios_card.append(self._make_spec_row(t("hw_model"), machine_full or hw.hostname))
        if hw.chassis_type:
            bios_card.append(self._make_spec_row(t("hw_chassis"), hw.chassis_type))
        if hw.board_vendor or hw.board_name:
            bios_card.append(self._make_spec_row(t("hw_board"), f"{hw.board_vendor} {hw.board_name}".strip()))
        bios_card.append(self._make_spec_row(t("hw_bios_vendor"), hw.bios_vendor or t("hw_unknown")))
        bios_card.append(self._make_spec_row(t("hw_bios_version"), hw.bios_version or t("hw_unknown")))
        bios_card.append(self._make_spec_row(t("hw_bios_date"), hw.bios_date or t("hw_unknown")))
        bios_card.append(self._make_spec_row(t("hw_boot_mode"), hw.boot_mode, pill_variant="info"))
        sb_var = "known" if hw.secure_boot in ("Activé", "Enabled") else ("medium" if hw.secure_boot in ("Désactivé", "Disabled") else "info")
        bios_card.append(self._make_spec_row(t("hw_secure_boot"), hw.secure_boot, pill_variant=sb_var))
        tpm_var = "known" if "2.0" in hw.tpm_version else "info"
        bios_card.append(self._make_spec_row(t("hw_tpm"), hw.tpm_version, pill_variant=tpm_var))
        bios_card.append(self._make_spec_row(t("hw_os_kernel"), f"{hw.os_name or '?'} · {hw.kernel} ({hw.arch})"))
        if hw.desktop_env or hw.display_server:
            bios_card.append(self._make_spec_row(t("hw_desktop"), f"{hw.desktop_env or '?'} ({hw.display_server or '?'})"))
        bios_card.append(self._make_spec_row(t("hw_uptime"), f"{hw.uptime_human or '?'}  ·  load {hw.load_avg or '?'}"))
        bios_card.append(self._make_spec_row(t("hw_sys_time"), hw.system_time or "?"))
        top_cols.append(bios_card)

        right_stack = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=14)

        cpu_card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        cpu_card.add_css_class("card")
        cpu_card.append(make_label(t("hw_card_cpu"), css_classes=["card-title"]))
        cpu_card.append(self._make_spec_row(t("hw_cpu_model"), hw.cpu_model or t("hw_unknown")))
        cpu_card.append(self._make_spec_row(t("hw_cpu_cores"), t("hw_cpu_cores_val", cores=hw.cpu_cores, threads=hw.cpu_threads)))
        cur_txt = f"{hw.cpu_cur_mhz / 1000:.2f} GHz ({int(hw.cpu_cur_mhz)} MHz)" if hw.cpu_cur_mhz else t("hw_unknown")
        cpu_card.append(self._make_spec_row(t("hw_cpu_cur"), cur_txt))
        if hw.cpu_min_mhz or hw.cpu_max_mhz:
            min_s = f"{hw.cpu_min_mhz / 1000:.2f} GHz" if hw.cpu_min_mhz else "?"
            max_s = f"{hw.cpu_max_mhz / 1000:.2f} GHz ({int(hw.cpu_max_mhz)} MHz)" if hw.cpu_max_mhz else "?"
            cpu_card.append(self._make_spec_row(t("hw_cpu_range"), f"{min_s}  →  {max_s}"))
        caches = " · ".join(
            f"{lbl}: {val}"
            for lbl, val in (("L1", hw.cpu_cache_l1), ("L2", hw.cpu_cache_l2), ("L3", hw.cpu_cache_l3))
            if val
        )
        if caches:
            cpu_card.append(self._make_spec_row(t("hw_cpu_cache"), caches))
        if hw.cpu_virtualization:
            cpu_card.append(self._make_spec_row(t("hw_cpu_virt"), hw.cpu_virtualization, pill_variant="known"))
        if hw.cpu_temp_c is not None:
            t_var = "critical" if hw.cpu_temp_c >= 85 else ("medium" if hw.cpu_temp_c >= 70 else "known")
            cpu_card.append(self._make_spec_row(t("hw_cpu_temp"), f"{hw.cpu_temp_c} °C", pill_variant=t_var))
        right_stack.append(cpu_card)

        ram_card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        ram_card.add_css_class("card")
        ram_card.append(make_label(t("hw_card_ram"), css_classes=["card-title"]))
        ram_card.append(
            self._make_spec_row(
                t("hw_ram_total"),
                t("hw_ram_val", total=hw.ram_total_gb, used=hw.ram_used_gb, avail=hw.ram_available_gb, pct=hw.ram_percent),
            )
        )
        ram_pb = Gtk.ProgressBar()
        ram_pb.set_fraction(max(0.0, min(1.0, hw.ram_percent / 100.0)))
        ram_card.append(ram_pb)
        if hw.swap_total_gb > 0:
            ram_card.append(self._make_spec_row(t("hw_swap"), t("hw_swap_val", used=hw.swap_used_gb, total=hw.swap_total_gb)))
        if hw.ram_type or hw.ram_speed:
            ram_card.append(self._make_spec_row(t("hw_ram_spec"), f"{hw.ram_type or '?'}  @  {hw.ram_speed or '?'}", pill_variant="low"))
        if hw.ram_modules:
            for mod in hw.ram_modules:
                ram_card.append(
                    self._make_spec_row(
                        t("hw_ram_stick", locator=mod.locator),
                        f"{mod.size_gb} GB · {mod.memory_type or '?'} · {mod.speed_mts or '?'} · {mod.form_factor or ''} {mod.manufacturer or ''}".strip(),
                    )
                )
        elif hw.ram_details_note:
            ram_card.append(make_label(hw.ram_details_note, css_classes=["dim-text"]))
        right_stack.append(ram_card)

        top_cols.append(right_stack)
        self.hw_content_box.append(top_cols)

        disk_card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        disk_card.add_css_class("card")
        disk_card.append(make_label(t("hw_card_disks", count=len(hw.disks)), css_classes=["card-title"]))
        if not hw.disks:
            disk_card.append(make_label(t("hw_no_disks"), css_classes=["dim-text"]))
        for d in hw.disks:
            row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
            row.add_css_class("data-row")
            row.append(make_pill(d.disk_type, "low" if "NVMe" in d.disk_type or "SSD" in d.disk_type else "info"))
            col = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
            col.set_hexpand(True)
            col.append(make_label(f"{d.model}  ({d.name})  —  {d.size_gb} GB", css_classes=["card-title"], selectable=True))
            col.append(
                make_label(
                    t("hw_disk_meta", tran=d.transport, mounts=", ".join(d.mountpoints) or "-"),
                    css_classes=["dim-text"],
                )
            )
            row.append(col)
            row.append(make_pill(t("hw_luks_yes") if d.encrypted_luks else t("hw_luks_no"), "known" if d.encrypted_luks else "medium"))
            disk_card.append(row)

        if hw.mounts:
            disk_card.append(make_label(t("hw_mounts_heading"), css_classes=["sub-heading"]))
            for m in hw.mounts[:10]:
                m_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
                m_box.add_css_class("data-row")
                m_top = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
                lbl = make_label(f"{m.mountpoint}  ({m.filesystem} · {m.fstype})", css_classes=["body-text"])
                lbl.set_hexpand(True)
                m_top.append(lbl)
                m_top.append(
                    make_label(
                        f"{m.used_gb} / {m.size_gb} GB ({m.used_percent:.0f}% · {t('hw_mount_free')}: {m.avail_gb} GB)",
                        wrap=False,
                        css_classes=["dim-text"],
                    )
                )
                m_box.append(m_top)
                mpb = Gtk.ProgressBar()
                mpb.set_fraction(max(0.0, min(1.0, m.used_percent / 100.0)))
                m_box.append(mpb)
                disk_card.append(m_box)
        self.hw_content_box.append(disk_card)

        bottom_cols = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=14)
        bottom_cols.set_homogeneous(True)

        gpu_bat_card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        gpu_bat_card.add_css_class("card")
        gpu_bat_card.append(make_label(t("hw_card_gpu_bat"), css_classes=["card-title"]))
        if hw.gpus:
            for idx, g in enumerate(hw.gpus, 1):
                gpu_bat_card.append(self._make_spec_row(f"GPU #{idx}", g))
        else:
            gpu_bat_card.append(self._make_spec_row("GPU", t("hw_no_gpu")))

        if hw.batteries:
            gpu_bat_card.append(make_label(t("hw_bat_heading"), css_classes=["sub-heading"]))
            for b in hw.batteries:
                health_txt = f" · {t('hw_bat_health')}: {b.health_percent}%" if b.health_percent is not None else ""
                cyc_txt = f" · {b.cycle_count} {t('hw_bat_cycles')}" if b.cycle_count is not None else ""
                gpu_bat_card.append(
                    self._make_spec_row(b.name, f"{b.capacity_percent}% ({b.status}){health_txt}{cyc_txt}")
                )
        bottom_cols.append(gpu_bat_card)

        net_hw_card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        net_hw_card.add_css_class("card")
        net_hw_card.append(make_label(t("hw_card_net", count=len(hw.network_interfaces)), css_classes=["card-title"]))
        if not hw.network_interfaces:
            net_hw_card.append(make_label(t("hw_no_net"), css_classes=["dim-text"]))
        for iface in hw.network_interfaces[:12]:
            row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
            row.add_css_class("data-row")
            row.append(make_pill(iface.kind, "low" if iface.kind in ("Wi-Fi", "Ethernet") else "info"))
            desc = f"{iface.name}  ·  {iface.ipv4 or t('hw_no_ipv4')}" + (f"  ·  {iface.speed_mbps}" if iface.speed_mbps else "")
            lbl = make_label(desc, css_classes=["body-text"], selectable=True)
            lbl.set_hexpand(True)
            row.append(lbl)
            row.append(make_pill(iface.state, "known" if iface.state == "UP" else "info"))
            net_hw_card.append(row)
        bottom_cols.append(net_hw_card)

        self.hw_content_box.append(bottom_cols)

    # ── PAGE 2: Configure & Launch Audit ───────────────────────────────────

    def _build_scan_page(self) -> Gtk.Widget:
        page = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=16)
        page.add_css_class("page-container")
        page.append(make_page_header(t("scan_title"), t("scan_subtitle")))

        cols = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=16)
        cols.set_homogeneous(True)

        left = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=14)

        target_card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        target_card.add_css_class("card")
        target_card.append(make_label(t("scan_sec_target"), css_classes=["card-title"]))

        mode_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=14)
        self.rb_local = Gtk.CheckButton(label=t("scan_local_pc"))
        self.rb_ssh = Gtk.CheckButton(label=t("scan_remote_ssh"))
        self.rb_ssh.set_group(self.rb_local)
        self.rb_local.set_active(True)
        self.rb_local.connect("toggled", lambda *_: self.ssh_box.set_visible(self.rb_ssh.get_active()))
        mode_row.append(self.rb_local)
        mode_row.append(self.rb_ssh)
        target_card.append(mode_row)

        self.ssh_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        self.entry_ssh_host = Gtk.Entry(placeholder_text=t("scan_ssh_host_ph"))
        user_port = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self.entry_ssh_user = Gtk.Entry(placeholder_text=t("scan_ssh_user_ph"))
        self.entry_ssh_user.set_hexpand(True)
        self.spin_ssh_port = Gtk.SpinButton.new_with_range(1, 65535, 1)
        self.spin_ssh_port.set_value(22)
        user_port.append(self.entry_ssh_user)
        user_port.append(make_label(t("scan_ssh_port"), wrap=False, css_classes=["dim-text"]))
        user_port.append(self.spin_ssh_port)

        self.entry_ssh_key = Gtk.Entry(placeholder_text=t("scan_ssh_key_ph"))
        self.entry_ssh_pass = Gtk.PasswordEntry()
        self.entry_ssh_pass.set_property("placeholder-text", t("scan_ssh_pass_ph"))
        self.entry_ssh_pass.set_show_peek_icon(True)
        for w in (self.entry_ssh_host, user_port, self.entry_ssh_key, self.entry_ssh_pass):
            self.ssh_box.append(w)
        self.ssh_box.set_visible(False)
        target_card.append(self.ssh_box)

        self.chk_sudo = make_check_button(t("scan_sudo_chk"))
        self.chk_sudo.connect("toggled", lambda *_: self.entry_sudo_pass.set_visible(self.chk_sudo.get_active()))
        target_card.append(self.chk_sudo)

        self.entry_sudo_pass = Gtk.PasswordEntry()
        self.entry_sudo_pass.set_property("placeholder-text", t("scan_sudo_pass_ph"))
        self.entry_sudo_pass.set_show_peek_icon(True)
        self.entry_sudo_pass.set_visible(False)
        target_card.append(self.entry_sudo_pass)
        left.append(target_card)

        scope_card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        scope_card.add_css_class("card")
        scope_card.append(make_label(t("scan_sec_scope"), css_classes=["card-title"]))
        self.chk_hardening = make_check_button(t("scan_opt_hardening"), active=True)
        self.chk_containers = make_check_button(t("scan_opt_containers"), active=True)
        self.chk_hygiene = make_check_button(t("scan_opt_hygiene"), active=True)
        self.chk_packages = make_check_button(t("scan_opt_packages"), active=True)
        self.chk_cve = make_check_button(t("scan_opt_cve"), active=True)
        self.chk_network = make_check_button(t("scan_opt_network"), active=True)

        deep_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        deep_box.add_css_class("card-subtle")
        self.chk_deep_scan = make_check_button(t("scan_opt_deep"), active=False)
        deep_box.append(self.chk_deep_scan)
        deep_box.append(make_label(t("scan_opt_deep_hint"), css_classes=["dim-text"]))

        self.dd_capture, _ = make_ellipsized_dropdown([t(k) for _, k in CAPTURE_KEYS])
        self.dd_capture.set_selected(0)

        for w in (
            self.chk_hardening,
            self.chk_containers,
            self.chk_hygiene,
            self.chk_packages,
            self.chk_cve,
            self.chk_network,
            deep_box,
            make_label(t("scan_capture_lbl"), css_classes=["dim-text"]),
            self.dd_capture,
        ):
            scope_card.append(w)
        left.append(scope_card)

        right = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=14)

        ai_card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=9)
        ai_card.add_css_class("card")
        ai_card.append(make_label(t("scan_sec_ai"), css_classes=["card-title"]))

        self.dd_provider, _ = make_ellipsized_dropdown([t(k) for _, k in PROVIDER_KEYS])
        saved_prov = get_saved_ai_provider()
        initial_prov_idx = 0
        if saved_prov is not None:
            for idx, (p_enum, _k) in enumerate(PROVIDER_KEYS):
                if p_enum == saved_prov:
                    initial_prov_idx = idx
                    break
        self._syncing_provider_dd = True
        try:
            self.dd_provider.set_selected(initial_prov_idx)
        finally:
            self._syncing_provider_dd = False
        self.dd_provider.connect("notify::selected", self._on_provider_dropdown_changed)
        ai_card.append(self.dd_provider)

        self.ai_fields_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        self.entry_ai_url = Gtk.Entry(placeholder_text=t("scan_ai_url_ph"))
        self.entry_ai_url.connect("activate", self._on_url_entry_committed)
        url_focus = Gtk.EventControllerFocus()
        url_focus.connect("leave", lambda *_: self._save_url_if_custom())
        self.entry_ai_url.add_controller(url_focus)
        self.ai_fields_box.append(make_label(t("scan_ai_url_lbl"), css_classes=["dim-text"]))
        self.ai_fields_box.append(self.entry_ai_url)

        self.ai_fields_box.append(make_label(t("scan_ai_key_lbl"), css_classes=["dim-text"]))

        key_status_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self.pill_key_status = make_pill(t("key_badge_none"), "info")
        self.btn_save_key = Gtk.Button(label=t("key_btn_save"))
        self.btn_save_key.add_css_class("btn-secondary")
        self.btn_save_key.connect("clicked", self._on_save_api_key_clicked)
        self.btn_delete_key = Gtk.Button(label=t("key_btn_delete"))
        self.btn_delete_key.add_css_class("btn-ghost")
        self.btn_delete_key.set_visible(False)
        self.btn_delete_key.connect("clicked", self._on_delete_api_key_clicked)
        key_status_row.append(self.pill_key_status)
        key_status_row.append(self.btn_save_key)
        key_status_row.append(self.btn_delete_key)
        self.ai_fields_box.append(key_status_row)

        self.entry_ai_key = Gtk.PasswordEntry()
        self.entry_ai_key.set_property("placeholder-text", t("scan_ai_key_ph"))
        # Never expose a peek icon so typed/stored keys cannot be casually revealed on screen
        self.entry_ai_key.set_show_peek_icon(False)
        self.entry_ai_key.connect("activate", self._on_key_entry_submit)
        key_focus = Gtk.EventControllerFocus()
        key_focus.connect("leave", lambda *_: self._maybe_persist_key_and_fetch(force=False))
        self.entry_ai_key.add_controller(key_focus)
        self.ai_fields_box.append(self.entry_ai_key)

        self.chk_remember_key = make_check_button(t("key_chk_remember"), active=True)
        self.ai_fields_box.append(self.chk_remember_key)

        models_hdr = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self.btn_fetch_models = Gtk.Button(label=t("scan_btn_fetch_models"))
        self.btn_fetch_models.add_css_class("btn-secondary")
        self.btn_fetch_models.connect("clicked", lambda *_: self._on_fetch_models(force=True))
        self.btn_reset_model = Gtk.Button(label=t("scan_btn_reset_model"))
        self.btn_reset_model.add_css_class("btn-ghost")
        self.btn_reset_model.set_visible(False)
        self.btn_reset_model.connect("clicked", self._on_reset_model_clicked)
        self.lbl_models_status = make_label("", css_classes=["dim-text"])
        self.lbl_models_status.set_hexpand(True)
        models_hdr.append(self.btn_fetch_models)
        models_hdr.append(self.btn_reset_model)
        models_hdr.append(self.lbl_models_status)
        self.ai_fields_box.append(models_hdr)

        self.ai_fields_box.append(make_label(t("scan_ai_model_lbl"), css_classes=["dim-text"]))
        self.dd_ai_model, self.model_string_list = make_ellipsized_dropdown([], enable_search=True)
        self.dd_ai_model.connect("notify::selected", self._on_model_dropdown_selected)
        self.ai_fields_box.append(self.dd_ai_model)

        auth_exp = Gtk.Expander(label=t("scan_auth_exp"))
        auth_inner = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        auth_inner.set_margin_top(6)
        self.entry_auth_header = Gtk.Entry(text="Authorization", placeholder_text=t("scan_auth_hdr_ph"))
        self.entry_auth_header.set_hexpand(True)
        self.entry_auth_scheme = Gtk.Entry(text="Bearer", placeholder_text=t("scan_auth_sch_ph"))
        auth_inner.append(self.entry_auth_header)
        auth_inner.append(self.entry_auth_scheme)
        auth_exp.set_child(auth_inner)
        self.ai_fields_box.append(auth_exp)

        priv_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=5)
        priv_box.add_css_class("card-privacy")
        priv_box.append(make_label(t("scan_privacy_title"), css_classes=["card-title"]))
        self.chk_ai_scrub = make_check_button(t("scan_chk_scrub"), active=True)
        self.chk_strict_cloud = make_check_button(t("scan_chk_strict"), active=True)
        priv_box.append(self.chk_ai_scrub)
        priv_box.append(self.chk_strict_cloud)
        self.ai_fields_box.append(priv_box)

        test_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self.btn_test_ai = Gtk.Button(label=t("scan_btn_test_ai"))
        self.btn_test_ai.add_css_class("btn-secondary")
        self.btn_test_ai.connect("clicked", self._on_test_ai)
        self.lbl_ai_test = make_label("", css_classes=["dim-text"])
        test_row.append(self.btn_test_ai)
        test_row.append(self.lbl_ai_test)
        self.ai_fields_box.append(test_row)

        ai_card.append(self.ai_fields_box)
        right.append(ai_card)

        risk_card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        risk_card.add_css_class("card-danger")
        risk_card.append(make_label(t("scan_risk_title"), css_classes=["card-title"]))
        risk_card.append(make_label(t("audit_risk_warning"), css_classes=["dim-text"]))
        self.chk_risk_ack = make_check_button(t("scan_risk_chk"), active=False)
        self.chk_risk_ack.connect("toggled", self._update_launch_sensitivity)
        risk_card.append(self.chk_risk_ack)

        self.btn_start_audit = Gtk.Button(label=t("scan_btn_launch"))
        self.btn_start_audit.add_css_class("nav-cta")
        self.btn_start_audit.set_sensitive(False)
        self.btn_start_audit.connect("clicked", self._on_start_audit)
        risk_card.append(self.btn_start_audit)
        right.append(risk_card)

        cols.append(left)
        cols.append(right)
        page.append(cols)
        return page

    # ── PAGE 3: Findings ───────────────────────────────────────────────────

    def _build_findings_page(self) -> Gtk.Widget:
        root = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        root.add_css_class("page-container")
        root.append(make_page_header(t("findings_title"), t("findings_subtitle")))

        # Search + wrapping Severity filter chips bar
        self.search_findings = Gtk.SearchEntry(placeholder_text=t("findings_search_ph"))
        self.search_findings.set_hexpand(True)
        self.search_findings.connect("search-changed", lambda *_: self._apply_findings_filter())
        root.append(self.search_findings)

        chips_flow = Gtk.FlowBox()
        chips_flow.set_selection_mode(Gtk.SelectionMode.NONE)
        chips_flow.set_row_spacing(6)
        chips_flow.set_column_spacing(6)
        for key, lbl_key in SEVERITY_FILTER_KEYS:
            chip = Gtk.Button(label=t(lbl_key))
            chip.add_css_class("filter-chip")
            if key == self._active_severity_filter:
                chip.add_css_class("chip-active")
            chip.connect("clicked", self._on_filter_chip_clicked, key)
            self._filter_chips[key] = chip
            chips_flow.append(chip)
        root.append(chips_flow)

        # Read-only guarantee strip
        ro_strip = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        ro_strip.add_css_class("card-privacy")
        ro_strip.append(make_label(t("readonly_banner"), css_classes=["body-text"]))
        root.append(ro_strip)

        toolbar = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        toolbar.add_css_class("card-subtle")

        tb_top = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        btn_all = Gtk.Button(label=t("btn_select_all"))
        btn_all.add_css_class("btn-ghost")
        btn_all.connect("clicked", self._on_select_all_fixable)

        btn_none = Gtk.Button(label=t("btn_select_none"))
        btn_none.add_css_class("btn-ghost")
        btn_none.connect("clicked", self._on_select_none)

        self.chk_prefer_ai_fix = make_check_button(t("chk_adapt_ai"), active=True)
        tb_top.append(btn_all)
        tb_top.append(btn_none)
        tb_top.append(self.chk_prefer_ai_fix)

        tb_bot = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        self.lbl_selected_count = make_label(t("selected_count", count=0), wrap=False, css_classes=["dim-text"])
        self.lbl_selected_count.set_hexpand(True)

        self.btn_generate_script = Gtk.Button(label=t("btn_generate_script"))
        self.btn_generate_script.add_css_class("nav-cta")
        self.btn_generate_script.set_sensitive(False)
        self.btn_generate_script.connect("clicked", self._on_generate_selected_script)
        tb_bot.append(self.lbl_selected_count)
        tb_bot.append(self.btn_generate_script)

        toolbar.append(tb_top)
        toolbar.append(tb_bot)
        root.append(toolbar)

        self.script_output_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        self.script_output_box.add_css_class("card")
        self.script_output_box.set_visible(False)
        root.append(self.script_output_box)

        self.findings_list_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        self.findings_list_box.append(
            make_empty_state("security-high-symbolic", t("empty_report_title"), t("empty_report_desc"))
        )
        root.append(self.findings_list_box)
        return root

    # ── PAGE 4: Network ────────────────────────────────────────────────────

    def _build_network_page(self) -> Gtk.Widget:
        page = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=14)
        page.add_css_class("page-container")
        page.append(make_page_header(t("net_title"), t("net_subtitle")))
        self.network_content_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=14)
        self.network_content_box.append(
            make_empty_state("network-transmit-receive-symbolic", t("net_empty_title"), t("net_empty_desc"))
        )
        page.append(self.network_content_box)
        return page

    # ── PAGE 5: CVEs ───────────────────────────────────────────────────────

    def _build_cves_page(self) -> Gtk.Widget:
        page = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=14)
        page.add_css_class("page-container")
        page.append(make_page_header(t("cves_title"), t("cves_subtitle")))
        self.cves_content_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        self.cves_content_box.append(
            make_empty_state("package-x-generic-symbolic", t("cves_empty_title"), t("cves_empty_desc"))
        )
        page.append(self.cves_content_box)
        return page

    # ── PAGE 5B: Audit Execution Command Log ───────────────────────────────

    def _build_log_page(self) -> Gtk.Widget:
        page = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=14)
        page.add_css_class("page-container")

        top = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
        hdr = make_page_header(t("log_title"), t("log_subtitle"))
        hdr.set_hexpand(True)
        top.append(hdr)

        actions_col = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        actions_col.set_valign(Gtk.Align.CENTER)
        self.btn_copy_log = Gtk.Button(label=t("log_btn_copy"))
        self.btn_copy_log.add_css_class("btn-secondary")
        self.btn_copy_log.set_sensitive(False)
        self.btn_copy_log.connect("clicked", self._on_copy_log)
        self.lbl_log_copy_status = make_label("", css_classes=["dim-text"])
        actions_col.append(self.btn_copy_log)
        actions_col.append(self.lbl_log_copy_status)
        top.append(actions_col)
        page.append(top)

        kpi_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
        kpi_row.set_homogeneous(True)
        lc1, self.log_kpi_total = make_kpi_card(t("log_kpi_total"), "--", "kpi-cyan")
        lc2, self.log_kpi_ok = make_kpi_card(t("log_kpi_ok"), "--", "kpi-green")
        lc3, self.log_kpi_denied = make_kpi_card(t("log_kpi_denied"), "--", "kpi-orange")
        lc4, self.log_kpi_duration = make_kpi_card(t("log_kpi_duration"), "--", "kpi-cyan")
        for c in (lc1, lc2, lc3, lc4):
            kpi_row.append(c)
        page.append(kpi_row)

        self.log_meta_pills = Gtk.FlowBox()
        self.log_meta_pills.set_selection_mode(Gtk.SelectionMode.NONE)
        self.log_meta_pills.set_row_spacing(6)
        self.log_meta_pills.set_column_spacing(6)
        page.append(self.log_meta_pills)

        self.log_denied_banner = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        self.log_denied_banner.add_css_class("card-subtle")
        self.log_denied_banner.set_visible(False)
        self.log_denied_lbl = make_label("", css_classes=["warn-text"])
        self.log_denied_lbl.set_hexpand(True)
        self.log_denied_banner.append(self.log_denied_lbl)
        page.append(self.log_denied_banner)

        filter_bar = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        chips_fb = Gtk.FlowBox()
        chips_fb.set_selection_mode(Gtk.SelectionMode.NONE)
        chips_fb.set_row_spacing(6)
        chips_fb.set_column_spacing(6)
        for key, lbl_key in (
            ("all", "log_filter_all"),
            ("ok", "log_filter_ok"),
            ("empty", "log_filter_empty"),
            ("denied", "log_filter_denied"),
            ("error", "log_filter_error"),
            ("api", "log_filter_api"),
        ):
            chip = Gtk.Button(label=t(lbl_key))
            chip.add_css_class("filter-chip")
            if key == self._active_log_filter:
                chip.add_css_class("chip-active")
            chip.connect("clicked", self._on_log_filter_clicked, key)
            self._log_filter_chips[key] = chip
            chips_fb.append(chip)
        filter_bar.append(chips_fb)

        self.search_log = Gtk.SearchEntry()
        self.search_log.set_property("placeholder-text", t("log_search_ph"))
        self.search_log.connect("search-changed", lambda *_: self._apply_log_filter())
        filter_bar.append(self.search_log)
        page.append(filter_bar)

        self.log_list_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        self.log_list_box.append(
            make_empty_state("utilities-terminal-symbolic", t("log_empty_title"), t("log_empty_desc"))
        )
        page.append(self.log_list_box)
        return page

    # ── PAGE 6: Known Findings ─────────────────────────────────────────────

    def _build_known_page(self) -> Gtk.Widget:
        page = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=16)
        page.add_css_class("page-container")
        page.append(make_page_header(t("known_title"), t("known_subtitle")))
        self.known_content_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=14)
        page.append(self.known_content_box)
        return page

    # ── PAGE 6B: Continuous Monitoring & Baseline Diff ─────────────────────

    def _build_monitoring_page(self) -> Gtk.Widget:
        page = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=16)
        page.add_css_class("page-container")
        page.append(make_page_header(t("mon_title"), t("mon_subtitle")))

        sched_card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        sched_card.add_css_class("card")

        top_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        lbl_t = make_label(t("mon_sched_card_title"), css_classes=["card-title"])
        lbl_t.set_hexpand(True)
        self.pill_tray_status = make_pill(t("mon_tray_inactive"), "info")
        self.pill_sched_status = make_pill(t("mon_status_inactive"), "info")
        top_row.append(lbl_t)
        top_row.append(self.pill_tray_status)
        top_row.append(self.pill_sched_status)
        sched_card.append(top_row)
        sched_card.append(make_label(t("mon_sched_desc"), css_classes=["dim-text"]))

        cad_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        cad_row.append(make_label(t("mon_cadence_lbl"), wrap=False, css_classes=["dim-text"]))
        self.dd_cadence, _ = make_ellipsized_dropdown([t(k) for _, k in CADENCE_KEYS])
        self.dd_cadence.set_selected(1)  # daily
        cad_row.append(self.dd_cadence)
        sched_card.append(cad_row)

        self.chk_sched_notify = make_check_button(t("mon_chk_notify"), active=True)
        self.chk_sched_only_reg = make_check_button(t("mon_chk_only_reg"), active=True)
        self.chk_sched_tray = make_check_button(t("mon_chk_tray"), active=True)
        sched_card.append(self.chk_sched_notify)
        sched_card.append(self.chk_sched_only_reg)
        sched_card.append(self.chk_sched_tray)

        self.lbl_tray_hint = make_label("", css_classes=["dim-text"])
        sched_card.append(self.lbl_tray_hint)

        btns_flow = Gtk.FlowBox()
        btns_flow.set_selection_mode(Gtk.SelectionMode.NONE)
        btns_flow.set_row_spacing(8)
        btns_flow.set_column_spacing(8)

        self.btn_sched_enable = Gtk.Button(label=t("mon_btn_enable"))
        self.btn_sched_enable.add_css_class("nav-cta")
        self.btn_sched_enable.connect("clicked", self._on_schedule_enable_clicked)

        self.btn_sched_disable = Gtk.Button(label=t("mon_btn_disable"))
        self.btn_sched_disable.add_css_class("btn-secondary")
        self.btn_sched_disable.connect("clicked", self._on_schedule_disable_clicked)

        self.btn_sched_test_notif = Gtk.Button(label=t("mon_btn_test_notify"))
        self.btn_sched_test_notif.add_css_class("btn-ghost")
        self.btn_sched_test_notif.connect("clicked", self._on_test_notification_clicked)

        self.btn_sched_run_now = Gtk.Button(label=t("mon_btn_run_now"))
        self.btn_sched_run_now.add_css_class("btn-secondary")
        self.btn_sched_run_now.connect("clicked", self._on_watch_run_now_clicked)

        for b in (self.btn_sched_enable, self.btn_sched_disable, self.btn_sched_test_notif, self.btn_sched_run_now):
            btns_flow.append(b)
        sched_card.append(btns_flow)

        self.lbl_sched_meta = make_label("", css_classes=["dim-text"], selectable=True)
        sched_card.append(self.lbl_sched_meta)
        page.append(sched_card)

        self.mon_diff_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        self.mon_diff_box.add_css_class("card")
        page.append(self.mon_diff_box)
        return page

    def _refresh_monitoring_view(self) -> None:
        st = get_schedule_status()
        is_active = bool(st["systemd_active"])
        for cls in ("pill-known", "pill-info", "pill-medium"):
            self.pill_sched_status.remove_css_class(cls)
        if is_active:
            self.pill_sched_status.set_text(t("mon_status_active"))
            self.pill_sched_status.add_css_class("pill-known")
        elif st["enabled"]:
            self.pill_sched_status.set_text(t("mon_status_active"))
            self.pill_sched_status.add_css_class("pill-medium")
        else:
            self.pill_sched_status.set_text(t("mon_status_inactive"))
            self.pill_sched_status.add_css_class("pill-info")

        cad_val = str(st.get("cadence") or "daily")
        cad_idx = next((i for i, (c, _k) in enumerate(CADENCE_KEYS) if c == cad_val), 1)
        self.dd_cadence.set_selected(cad_idx)
        self.chk_sched_notify.set_active(bool(st.get("notify_desktop", True)))
        self.chk_sched_only_reg.set_active(bool(st.get("notify_only_regressions", True)))
        self.chk_sched_tray.set_active(bool(st.get("tray_icon", True)))

        for cls in ("pill-known", "pill-info", "pill-medium"):
            self.pill_tray_status.remove_css_class(cls)
        if st.get("tray_running"):
            self.pill_tray_status.set_text(t("mon_tray_active"))
            self.pill_tray_status.add_css_class("pill-known")
        else:
            self.pill_tray_status.set_text(t("mon_tray_inactive"))
            self.pill_tray_status.add_css_class("pill-info")

        self.lbl_tray_hint.set_text(str(st.get("tray_hint") or ""))

        meta_parts: list[str] = []
        if st.get("next_trigger"):
            meta_parts.append(t("mon_next_run_fmt", next_run=st["next_trigger"]))
        if st.get("last_run_at"):
            meta_parts.append(
                t(
                    "mon_last_run_fmt",
                    last_run=str(st["last_run_at"])[:19].replace("T", " "),
                    status=st.get("last_status") or "-",
                )
            )
        self.lbl_sched_meta.set_text("\n".join(meta_parts))

        clear_box(self.mon_diff_box)
        self.mon_diff_box.append(make_label(t("mon_diff_card_title"), css_classes=["card-title"]))
        rep = self.current_report
        if not rep or not rep.diff:
            self.mon_diff_box.append(
                make_empty_state("alarm-symbolic", t("mon_diff_empty_title"), t("mon_diff_empty_desc"))
            )
            return

        d = rep.diff
        hdr = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        badge_txt = (
            t("dash_diff_regression")
            if d.has_regressions
            else (t("dash_diff_improved") if d.score_delta > 0 or d.resolved_findings else t("dash_diff_stable"))
        )
        badge_var = "critical" if d.has_regressions else ("known" if d.score_delta > 0 or d.resolved_findings else "info")
        hdr.append(make_pill(badge_txt, badge_var))
        hdr.append(make_pill(f"{d.previous_score} → {rep.security_score}/100 ({d.score_delta:+d})", badge_var))
        hdr.append(make_label(f"vs {d.previous_report_id} ({d.previous_created_at[:19].replace('T', ' ')})", css_classes=["dim-text"]))
        self.mon_diff_box.append(hdr)

        has_any = False
        for heading_key, items, row_cls in (
            ("mon_diff_new_findings", d.new_finding_titles, "data-row-alert"),
            ("mon_diff_escalations", d.severity_escalations, "data-row-alert"),
            ("mon_diff_new_ports", d.new_exposed_ports, "data-row-alert"),
            ("mon_diff_new_cves", d.new_cves, "data-row-alert"),
            ("mon_diff_resolved_findings", d.resolved_finding_titles, "data-row"),
        ):
            if not items:
                continue
            has_any = True
            self.mon_diff_box.append(make_label(t(heading_key, count=len(items)), css_classes=["sub-heading"]))
            for it in items[:20]:
                row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
                row.add_css_class(row_cls)
                row.append(make_label(it, css_classes=["body-text"], selectable=True))
                self.mon_diff_box.append(row)

        if not has_any:
            self.mon_diff_box.append(make_label(t("mon_diff_no_changes"), css_classes=["dim-text"]))

    def _on_schedule_enable_clicked(self, *_args) -> None:
        idx = self.dd_cadence.get_selected()
        cadence = CADENCE_KEYS[idx][0] if 0 <= idx < len(CADENCE_KEYS) else "daily"
        cfg: ScheduleConfig = load_schedule_config()
        cfg.cadence = cadence
        cfg.notify_desktop = self.chk_sched_notify.get_active()
        cfg.notify_only_regressions = self.chk_sched_only_reg.get_active()
        cfg.tray_icon = self.chk_sched_tray.get_active()
        ok, msg = enable_schedule(cfg)
        self._refresh_monitoring_view()
        self.lbl_sched_meta.set_text(msg)
        if not ok:
            self._show_info_dialog("Schedule", msg)

    def _on_schedule_disable_clicked(self, *_args) -> None:
        _ok, msg = disable_schedule()
        self._refresh_monitoring_view()
        self.lbl_sched_meta.set_text(msg)

    def _on_test_notification_clicked(self, *_args) -> None:
        ok, msg = send_desktop_notification(
            t("mon_test_notif_title"),
            t("mon_test_notif_body"),
            urgency="normal",
        )
        self.lbl_sched_meta.set_text(msg)
        if not ok:
            self._show_info_dialog("Notification", msg)

    def _on_watch_run_now_clicked(self, *_args) -> None:
        self.btn_sched_run_now.set_sensitive(False)
        self.btn_sched_run_now.set_label(t("mon_running_now"))

        def _worker() -> None:
            try:
                report, _notified, msg = run_scheduled_watch_audit(force_notify=self.chk_sched_notify.get_active())

                def _done() -> bool:
                    self.btn_sched_run_now.set_sensitive(True)
                    self.btn_sched_run_now.set_label(t("mon_btn_run_now"))
                    self.render_report(report)
                    self._refresh_monitoring_view()
                    self._refresh_privacy_history_view()
                    self.lbl_sched_meta.set_text(msg)
                    return False

                GLib.idle_add(_done)
            except Exception as exc:
                err_txt = str(exc)

                def _err() -> bool:
                    self.btn_sched_run_now.set_sensitive(True)
                    self.btn_sched_run_now.set_label(t("mon_btn_run_now"))
                    self._show_info_dialog("Error", err_txt)
                    return False

                GLib.idle_add(_err)

        threading.Thread(target=_worker, daemon=True).start()

    # ── PAGE 7: Privacy & Rollback ─────────────────────────────────────────

    def _build_privacy_history_page(self) -> Gtk.Widget:
        page = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=16)
        page.add_css_class("page-container")
        page.append(make_page_header(t("priv_title"), t("priv_subtitle")))

        self.privacy_inspector_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        self.privacy_inspector_box.add_css_class("card-privacy")
        page.append(self.privacy_inspector_box)

        self.history_reports_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        self.history_reports_box.add_css_class("card")
        page.append(self.history_reports_box)

        self.history_scripts_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        self.history_scripts_box.add_css_class("card")
        page.append(self.history_scripts_box)
        return page

    # ── Config Getters & AI Model Discovery ────────────────────────────────

    def _get_target_config(self) -> TargetConfig:
        is_ssh = self.rb_ssh.get_active()
        return TargetConfig(
            mode=TargetMode.SSH if is_ssh else TargetMode.LOCAL,
            host=self.entry_ssh_host.get_text().strip() or "localhost",
            port=int(self.spin_ssh_port.get_value()),
            username=self.entry_ssh_user.get_text().strip() or None,
            key_path=self.entry_ssh_key.get_text().strip() or None,
            password=self.entry_ssh_pass.get_text() or None,
            use_sudo=self.chk_sudo.get_active(),
            sudo_password=self.entry_sudo_pass.get_text() or None,
        )

    def _selected_model(self) -> str:
        idx = self.dd_ai_model.get_selected()
        if 0 <= idx < len(self._available_models):
            return self._available_models[idx]
        return ""

    def _get_ai_config(self) -> AIConfig:
        idx = self.dd_provider.get_selected()
        provider = PROVIDER_KEYS[idx][0] if 0 <= idx < len(PROVIDER_KEYS) else AIProviderType.NONE
        return AIConfig(
            provider=provider,
            base_url=self.entry_ai_url.get_text().strip(),
            model=self._selected_model(),
            api_key=self.entry_ai_key.get_text().strip(),
            auth_header_name=self.entry_auth_header.get_text().strip() or "Authorization",
            auth_scheme=self.entry_auth_scheme.get_text().strip(),
            privacy_scrub=self.chk_ai_scrub.get_active(),
            strict_cloud_mode=self.chk_strict_cloud.get_active(),
            language=self._lang,
        )

    def _get_audit_options(self) -> AuditOptions:
        cap_idx = self.dd_capture.get_selected()
        cap_sec = CAPTURE_KEYS[cap_idx][0] if 0 <= cap_idx < len(CAPTURE_KEYS) else 0
        ai_cfg = self._get_ai_config()
        return AuditOptions(
            include_hardening=self.chk_hardening.get_active(),
            include_containers=self.chk_containers.get_active(),
            include_hygiene=self.chk_hygiene.get_active(),
            include_packages=self.chk_packages.get_active(),
            include_cve_lookup=self.chk_cve.get_active(),
            include_network=self.chk_network.get_active(),
            deep_scan=self.chk_deep_scan.get_active(),
            network_capture_seconds=cap_sec,
            ask_ai=ai_cfg.provider != AIProviderType.NONE,
            risk_acknowledged=self.chk_risk_ack.get_active(),
        )

    def _selected_provider(self) -> AIProviderType:
        idx = self.dd_provider.get_selected()
        return PROVIDER_KEYS[idx][0] if 0 <= idx < len(PROVIDER_KEYS) else AIProviderType.NONE

    def _refresh_key_vault_status(self) -> bool:
        provider = self._selected_provider()
        stored, backend = has_api_key(provider.value)
        for cls in ("pill-known", "pill-info", "pill-medium"):
            self.pill_key_status.remove_css_class(cls)
        if stored:
            badge_key = "key_badge_keyring" if backend == "keyring" else "key_badge_vault"
            self.pill_key_status.set_text(t(badge_key))
            self.pill_key_status.add_css_class("pill-known")
            self.btn_delete_key.set_visible(True)
            self.entry_ai_key.set_property("placeholder-text", t("scan_ai_key_ph_saved"))
        else:
            self.pill_key_status.set_text(t("key_badge_none"))
            self.pill_key_status.add_css_class("pill-info")
            self.btn_delete_key.set_visible(False)
            self.entry_ai_key.set_property("placeholder-text", t("scan_ai_key_ph"))
        return stored

    def _persist_typed_key_if_requested(self) -> bool:
        """If the user typed a key and remember is checked, save it into the encrypted vault & clear the input."""
        raw_key = self.entry_ai_key.get_text().strip()
        provider = self._selected_provider()
        if not raw_key or provider == AIProviderType.NONE:
            return False
        if not self.chk_remember_key.get_active():
            return False
        backend = store_api_key(provider.value, raw_key)
        self.entry_ai_key.set_text("")
        self._refresh_key_vault_status()
        backend_label = "Keyring" if backend == "keyring" else "AES-256"
        self.lbl_models_status.set_text(t("key_msg_saved", backend=backend_label))
        return True

    def _on_save_api_key_clicked(self, *_args) -> None:
        raw_key = self.entry_ai_key.get_text().strip()
        provider = self._selected_provider()
        if not raw_key or provider == AIProviderType.NONE:
            return
        backend = store_api_key(provider.value, raw_key)
        self.entry_ai_key.set_text("")
        self._refresh_key_vault_status()
        backend_label = "Keyring" if backend == "keyring" else "AES-256"
        self.lbl_models_status.set_text(t("key_msg_saved", backend=backend_label))
        self._on_fetch_models(force=True)

    def _on_delete_api_key_clicked(self, *_args) -> None:
        provider = self._selected_provider()
        delete_api_key(provider.value)
        self.entry_ai_key.set_text("")
        self._last_model_fetch_key = None
        self._refresh_key_vault_status()
        self.lbl_models_status.set_text(t("key_msg_deleted", provider=provider.value))

    def _on_key_entry_submit(self, *_args) -> None:
        self._persist_typed_key_if_requested()
        self._on_fetch_models(force=True)

    def _maybe_persist_key_and_fetch(self, *, force: bool = False) -> None:
        if self.entry_ai_key.get_text().strip():
            self._persist_typed_key_if_requested()
            self._on_fetch_models(force=True)
        elif force:
            self._on_fetch_models(force=True)

    def _on_provider_dropdown_changed(self, *_args) -> None:
        if self._syncing_provider_dd:
            return
        self._on_provider_changed(auto_fetch=True, save_pref=True)

    def _save_url_if_custom(self) -> None:
        provider = self._selected_provider()
        url = self.entry_ai_url.get_text().strip()
        if provider != AIProviderType.NONE and url and url != DEFAULT_BASE_URLS.get(provider, ""):
            save_ai_base_url_pref(provider, url)

    def _on_url_entry_committed(self, *_args) -> None:
        self._save_url_if_custom()
        self._on_fetch_models(force=True)

    def _on_provider_changed(self, *, auto_fetch: bool = True, save_pref: bool = False) -> None:
        provider = self._selected_provider()
        if save_pref:
            save_ai_provider_pref(provider)
        is_none = provider == AIProviderType.NONE
        self.ai_fields_box.set_visible(not is_none)
        self._last_model_fetch_key = None
        has_saved_key = False
        if not is_none:
            saved_url = get_saved_ai_base_url(provider)
            self.entry_ai_url.set_text(saved_url or DEFAULT_BASE_URLS.get(provider, ""))
            saved_model = get_saved_ai_model(provider)
            initial_model = saved_model or DEFAULT_MODELS.get(provider, "")
            self._set_model_choices([initial_model] if initial_model else [], select_model=initial_model)
            self.btn_reset_model.set_visible(bool(saved_model))
            self.lbl_models_status.set_text(
                t("scan_model_saved_fmt", model=saved_model) if saved_model else ""
            )
            self.entry_ai_key.set_text("")
            has_saved_key = self._refresh_key_vault_status()
        self.lbl_ai_test.set_text("")
        shield_txt = (
            t("rail_shield_offline")
            if is_none
            else (t("rail_shield_local") if provider == AIProviderType.OLLAMA else t("rail_shield_cloud"))
        )
        self.rail_shield_lbl.set_text(shield_txt)
        if auto_fetch and not is_none and (provider == AIProviderType.OLLAMA or has_saved_key):
            self._on_fetch_models(force=False)

    def _set_model_choices(self, models: list[str], *, select_model: str = "") -> None:
        self._syncing_model_dd = True
        try:
            items = list(dict.fromkeys(m for m in models if m))
            if select_model and select_model not in items:
                items.insert(0, select_model)
            self._available_models = items
            self.model_string_list.splice(0, self.model_string_list.get_n_items(), self._available_models)
            if self._available_models:
                target_idx = 0
                if select_model and select_model in self._available_models:
                    target_idx = self._available_models.index(select_model)
                self.dd_ai_model.set_selected(target_idx)
        finally:
            self._syncing_model_dd = False

    def _on_model_dropdown_selected(self, *_args) -> None:
        if self._syncing_model_dd:
            return
        chosen = self._selected_model()
        provider = self._selected_provider()
        if provider != AIProviderType.NONE and chosen:
            save_ai_model_pref(provider, chosen)
            self.btn_reset_model.set_visible(True)
            self.lbl_models_status.set_text(t("scan_model_saved_fmt", model=chosen))

    def _on_reset_model_clicked(self, *_args) -> None:
        provider = self._selected_provider()
        if provider == AIProviderType.NONE:
            return
        clear_saved_ai_model_pref(provider)
        self.btn_reset_model.set_visible(False)
        if self._available_models:
            latest = self._available_models[0]
            self._set_model_choices(self._available_models, select_model=latest)
            self.lbl_models_status.set_text(t("scan_model_auto_latest_fmt", model=latest))
        self._on_fetch_models(force=True)

    def _update_launch_sensitivity(self, *_args) -> None:
        self.btn_start_audit.set_sensitive(self.chk_risk_ack.get_active() and not self._audit_running)

    def _on_fetch_models(self, *, force: bool = True) -> None:
        self._persist_typed_key_if_requested()
        cfg = self._get_ai_config()
        if cfg.provider == AIProviderType.NONE:
            return
        stored_ok, _ = has_api_key(cfg.provider.value)
        if not force and not cfg.is_local and not cfg.api_key and not stored_ok:
            return

        fetch_key = (cfg.provider.value, cfg.base_url, "stored" if stored_ok else str(bool(cfg.api_key)))
        if not force and fetch_key == self._last_model_fetch_key:
            return
        self._last_model_fetch_key = fetch_key

        self.lbl_models_status.set_text(t("scan_fetching_models"))
        self.btn_fetch_models.set_sensitive(False)
        target_provider = cfg.provider

        def _worker() -> None:
            models, status_msg = list_available_models(cfg)

            def _done() -> bool:
                self.btn_fetch_models.set_sensitive(True)
                if self._selected_provider() != target_provider:
                    return False
                if models:
                    saved_model = get_saved_ai_model(target_provider)
                    if saved_model:
                        display_models = (
                            models if saved_model in models else [saved_model, *models]
                        )
                        self._set_model_choices(display_models, select_model=saved_model)
                        self.btn_reset_model.set_visible(True)
                        self.lbl_models_status.set_text(
                            f"{status_msg} · {t('scan_model_saved_fmt', model=saved_model)}"
                        )
                    else:
                        # No pinned model yet: automatically select the latest released model (models[0])
                        latest_model = models[0]
                        self._set_model_choices(models, select_model=latest_model)
                        self.btn_reset_model.set_visible(False)
                        self.lbl_models_status.set_text(
                            f"{status_msg} · {t('scan_model_auto_latest_fmt', model=latest_model)}"
                        )
                else:
                    self.lbl_models_status.set_text(status_msg)
                return False

            GLib.idle_add(_done)

        threading.Thread(target=_worker, daemon=True).start()

    def _on_test_ai(self, *_args) -> None:
        self._persist_typed_key_if_requested()
        cfg = self._get_ai_config()
        self.lbl_ai_test.set_text(t("scan_testing_ai"))
        self.btn_test_ai.set_sensitive(False)

        def _worker() -> None:
            ok, msg = test_ai_connection(cfg)

            def _done() -> bool:
                self.lbl_ai_test.set_text(f"{'OK — ' if ok else 'ERR — '}{msg}")
                self.btn_test_ai.set_sensitive(True)
                return False

            GLib.idle_add(_done)

        threading.Thread(target=_worker, daemon=True).start()

    # ── Audit Execution ────────────────────────────────────────────────────

    def _on_start_audit(self, *_args) -> None:
        if not self.chk_risk_ack.get_active() or self._audit_running:
            return
        self._persist_typed_key_if_requested()
        self._audit_running = True
        self._update_launch_sensitivity()
        self.progress_banner.set_visible(True)
        self.progress_label.set_text(t("msg_progress_init"))
        self.progress_bar.set_fraction(0.05)

        target = self._get_target_config()
        ai_cfg = self._get_ai_config()
        opts = self._get_audit_options()

        def _progress(msg: str, pct: int) -> None:
            def _upd() -> bool:
                self.progress_label.set_text(f"[{pct}%] {msg}")
                self.progress_bar.set_fraction(max(0.0, min(1.0, pct / 100.0)))
                return False

            GLib.idle_add(_upd)

        def _worker() -> None:
            try:
                report = run_full_audit(target, ai_cfg, opts, progress_callback=_progress)

                def _ok() -> bool:
                    self._audit_running = False
                    self._update_launch_sensitivity()
                    self.progress_banner.set_visible(False)
                    self.render_report(report)
                    self._refresh_known_view()
                    self._refresh_privacy_history_view()
                    self._navigate("dashboard")
                    return False

                GLib.idle_add(_ok)
            except Exception as exc:
                err_msg = str(exc)
                is_sudo_err = isinstance(exc, SudoAuthError)

                def _fail() -> bool:
                    self._audit_running = False
                    self._update_launch_sensitivity()
                    self.progress_banner.set_visible(False)
                    if is_sudo_err:
                        self.entry_sudo_pass.set_text("")
                    self._show_info_dialog(t("msg_audit_err"), err_msg)
                    return False

                GLib.idle_add(_fail)

        threading.Thread(target=_worker, daemon=True).start()

    # ── Report Rendering ───────────────────────────────────────────────────

    def render_report(self, report: AuditReport) -> None:
        self.current_report = report
        self.selected_findings.clear()
        self._finding_checkboxes.clear()
        self.btn_export_md.set_sensitive(True)
        self.script_output_box.set_visible(False)

        self.header_title_lbl.set_text(f"Sentinux — {report.target_label} ({report.os_info.distro_name})")
        self.rail_target_lbl.set_text(t("rail_target_fmt", target=report.target_label, distro=report.os_info.distro_name))

        active_problems = sum(1 for f in report.findings if not f.is_known)
        leaks_n = len(report.network.leak_alerts) if report.network else 0
        self._set_nav_badge("findings", active_problems, alert=any(f.severity in (Severity.CRITICAL, Severity.HIGH) for f in report.findings))
        self._set_nav_badge("network", leaks_n, alert=leaks_n > 0)
        has_fixable_cves = any(v.fix_available is True for v in report.vulnerabilities)
        self._set_nav_badge("cves", len(report.vulnerabilities), alert=has_fixable_cves)
        denied_cmds = sum(1 for e in report.command_log if e.status == "denied")
        self._set_nav_badge("log", len(report.command_log), alert=denied_cmds > 0, ok=(len(report.command_log) > 0 and denied_cmds == 0))
        if report.diff:
            diff_n = len(report.diff.new_findings) + len(report.diff.new_exposed_ports) + len(report.diff.new_cves)
            self._set_nav_badge("monitoring", diff_n, alert=report.diff.has_regressions, ok=(not report.diff.has_regressions and diff_n == 0))
        else:
            self._set_nav_badge("monitoring", 0)

        self._render_dashboard(report)
        self._update_dashboard_hw_strip()
        if report.hardware:
            self._hardware_view_mode = "audited"
            self.btn_hw_audited.add_css_class("chip-active")
            self.btn_hw_local.remove_css_class("chip-active")
        self._render_hardware_view()
        self._apply_findings_filter()
        self._render_network(report)
        self._render_cves(report)
        self._render_log_view(report)
        self._refresh_monitoring_view()
        self._render_privacy_inspector(report)
        self._update_selection_controls()

    def _render_dashboard(self, report: AuditReport) -> None:
        self.score_gauge.set_score(report.security_score, report.risk_grade)
        self.dash_title.set_text(f"{report.target_label} — {report.os_info.distro_name}")
        self.dash_subtitle.set_text(
            t("dash_report_sub", report_id=report.report_id, date=report.created_at[:19].replace("T", " "))
        )

        child = self.dash_os_pills.get_first_child()
        while child is not None:
            nxt = child.get_next_sibling()
            self.dash_os_pills.remove(child)
            child = nxt

        for txt in (
            t("pill_family", val=report.os_info.family.value),
            t("pill_kernel", val=report.os_info.kernel or "?"),
            t("pill_pkgs", val=report.os_info.package_manager),
            t("pill_fw", val=report.os_info.firewall_tool),
            t("pill_mac", val=report.os_info.mac_system),
            t("pill_priv", val=t("priv_root") if report.os_info.is_root else t("priv_user")),
        ):
            self.dash_os_pills.append(make_pill(txt))
        self.dash_os_pills.append(
            make_pill(
                t("pill_mode_deep") if report.deep_scan else t("pill_mode_std"),
                "low" if report.deep_scan else "info",
            )
        )
        if report.scan_duration_seconds:
            self.dash_os_pills.append(
                make_pill(t("pill_duration", sec=f"{report.scan_duration_seconds:.1f}"), "info")
            )
        self.btn_dash_log.set_visible(bool(report.command_log))
        if report.command_log:
            self.btn_dash_log.set_label(t("dash_btn_log", count=len(report.command_log)))

        crit_high = sum(1 for f in report.findings if f.severity in (Severity.CRITICAL, Severity.HIGH))
        known_n = sum(1 for f in report.findings if f.is_known)
        exposed_n = sum(1 for s in report.network.listening_sockets if s.exposed_externally) if report.network else 0
        leaks_n = len(report.network.leak_alerts) if report.network else 0

        self.kpi_crit_high.set_text(str(crit_high))
        self.kpi_known.set_text(str(known_n))
        self.kpi_exposed.set_text(str(exposed_n))
        self.kpi_leaks.set_text(str(leaks_n))

        clear_box(self.dash_diff_card)
        if report.diff:
            d = report.diff
            self.dash_diff_card.set_visible(True)
            d_top = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
            d_lbl = make_label(t("dash_diff_title"), css_classes=["card-title"])
            d_lbl.set_hexpand(True)
            d_top.append(d_lbl)
            badge_txt = (
                t("dash_diff_regression")
                if d.has_regressions
                else (t("dash_diff_improved") if d.score_delta > 0 or d.resolved_findings else t("dash_diff_stable"))
            )
            badge_var = "critical" if d.has_regressions else ("known" if d.score_delta > 0 or d.resolved_findings else "info")
            d_top.append(make_pill(badge_txt, badge_var))
            btn_diff = Gtk.Button(label=t("dash_btn_diff_details"))
            btn_diff.add_css_class("btn-ghost")
            btn_diff.connect("clicked", lambda *_: self._navigate("monitoring"))
            d_top.append(btn_diff)
            self.dash_diff_card.append(d_top)
            self.dash_diff_card.append(
                make_label(
                    t(
                        "dash_diff_summary_fmt",
                        prev=d.previous_score,
                        delta=d.score_delta,
                        new_f=len(d.new_findings),
                        res_f=len(d.resolved_findings),
                        ports=len(d.new_exposed_ports),
                        cves=len(d.new_cves),
                    ),
                    css_classes=["dim-text"],
                )
            )
        else:
            self.dash_diff_card.set_visible(False)

        clear_box(self.dash_ai_card)
        if report.ai_summary:
            ai = report.ai_summary
            self.dash_ai_card.set_visible(True)
            top = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
            lbl = make_label(t("dash_ai_title"), css_classes=["card-title"])
            lbl.set_hexpand(True)
            top.append(lbl)
            top.append(make_pill(f"{ai.provider_used} / {ai.model_used}", "info"))
            if ai.scrubbed:
                top.append(make_pill(t("dash_ai_masked", count=ai.redactions_count), "known"))
            self.dash_ai_card.append(top)

            if ai.executive_summary:
                self.dash_ai_card.append(make_label(ai.executive_summary, css_classes=["body-text"], selectable=True))
            if ai.top_priorities:
                prios = "\n".join(f"•  {p}" for p in ai.top_priorities)
                self.dash_ai_card.append(make_label(t("dash_ai_priorities"), css_classes=["sub-heading"]))
                self.dash_ai_card.append(make_label(prios, css_classes=["body-text"]))
            if ai.network_assessment:
                self.dash_ai_card.append(make_label(t("dash_ai_network", text=ai.network_assessment), css_classes=["dim-text"]))
            if ai.raw_error:
                self.dash_ai_card.append(make_label(t("dash_ai_note", text=ai.raw_error), css_classes=["warn-text"]))
        else:
            self.dash_ai_card.set_visible(False)

        clear_box(self.dash_highlights_card)
        hdr = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        hl_title = make_label(t("dash_highlights_title"), css_classes=["card-title"])
        hl_title.set_hexpand(True)
        btn_all = Gtk.Button(label=t("dash_highlights_all"))
        btn_all.add_css_class("btn-ghost")
        btn_all.connect("clicked", lambda *_: self._navigate("findings"))
        hdr.append(hl_title)
        hdr.append(btn_all)
        self.dash_highlights_card.append(hdr)

        top_findings = [f for f in report.findings if not f.is_known][:5]
        if not top_findings:
            self.dash_highlights_card.append(make_pill(t("dash_no_active_issues"), "known"))
        else:
            for f in top_findings:
                row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
                row.add_css_class("data-row")
                row.append(make_pill(f.severity.value.upper(), f.severity.value))
                col = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
                col.set_hexpand(True)
                col.append(make_label(f.title, css_classes=["card-title"]))
                col.append(make_label(f.summary, css_classes=["dim-text"]))
                row.append(col)
                row.append(make_pill(f.category))
                self.dash_highlights_card.append(row)

    # ── Findings View ──────────────────────────────────────────────────────

    def _on_filter_chip_clicked(self, _btn: Gtk.Button | None, key: str) -> None:
        self._active_severity_filter = key
        for k, chip in self._filter_chips.items():
            if k == key:
                chip.add_css_class("chip-active")
            else:
                chip.remove_css_class("chip-active")
        self._apply_findings_filter()

    def _apply_findings_filter(self) -> None:
        clear_box(self.findings_list_box)
        self._finding_checkboxes.clear()
        if not self.current_report:
            self.findings_list_box.append(
                make_empty_state("security-high-symbolic", t("empty_report_title"), t("empty_report_desc"))
            )
            return

        query = self.search_findings.get_text().strip().lower()
        sev_filter = self._active_severity_filter
        filtered = []
        for f in self.current_report.findings:
            if sev_filter != "all" and f.severity.value != sev_filter:
                continue
            if query:
                hay = f"{f.id} {f.title} {f.category} {f.summary} {f.explanation} {f.known_reason}".lower()
                if query not in hay:
                    continue
            filtered.append(f)

        if not filtered:
            self.findings_list_box.append(
                make_empty_state("edit-find-symbolic", t("empty_filter_title"), t("empty_filter_desc"))
            )
            return

        for f in filtered:
            self.findings_list_box.append(self._create_finding_card(f))

    def _create_finding_card(self, f: Finding) -> Gtk.Widget:
        card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        card.add_css_class("finding-card")
        card.add_css_class(f"finding-{f.severity.value}")

        top = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        chk = Gtk.CheckButton()
        chk.set_active(f.id in self.selected_findings)
        chk.connect("toggled", self._on_finding_toggled, f.id)
        self._finding_checkboxes[f.id] = chk
        top.append(chk)

        title_col = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
        title_col.set_hexpand(True)
        title_col.append(make_label(f.title, css_classes=["card-title"]))
        title_col.append(make_label(f"{f.id} · {f.summary}", css_classes=["dim-text"]))
        top.append(title_col)

        sev_txt = t("sev_known_badge") if f.severity == Severity.KNOWN else f.severity.value.upper()
        top.append(make_pill(sev_txt, f.severity.value))
        top.append(make_pill(f.category))

        action = f.ai_remediation or f.remediation
        if action and not f.is_known:
            top.append(make_pill(f"Fix {action.source} · {action.risk_level.value}", "low" if action.risk_level.value == "low" else "medium"))
        card.append(top)

        if f.is_known:
            orig = f.original_severity.value.upper() if f.original_severity else "?"
            reason_s = t("known_reason_suffix", reason=f.known_reason) if f.known_reason else ""
            card.append(make_label(t("known_strip_fmt", orig=orig, reason=reason_s), css_classes=["known-strip"]))

        if f.ai_explanation:
            card.append(make_label(f.ai_explanation, css_classes=["body-text"], selectable=True))
        if f.recommendation:
            card.append(make_label(f.recommendation, css_classes=["body-text"]))

        details_parts: list[str] = []
        if f.explanation:
            details_parts.append(f.explanation)
        if f.evidence:
            details_parts.append(f.evidence)
        if action:
            cmds = "\n".join(f"$ {c}" for c in action.commands)
            details_parts.append(f"({action.source}, risk: {action.risk_level.value})\n{cmds}\n\n{action.crash_warning}")
        if details_parts:
            card.append(make_code_expander(t("exp_tech_details"), "\n\n".join(details_parts)))

        actions = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        if f.is_known:
            btn_reset = Gtk.Button(label=t("btn_reset_known"))
            btn_reset.add_css_class("btn-secondary")
            btn_reset.connect("clicked", self._on_reset_finding_clicked, f.id, self.current_report.target_label if self.current_report else "local")
            actions.append(btn_reset)
        else:
            btn_ack = Gtk.Button(label=t("btn_ack_known"))
            btn_ack.add_css_class("btn-success")
            btn_ack.connect("clicked", self._on_ack_finding_clicked, f)
            actions.append(btn_ack)

        btn_ai = Gtk.Button(label=t("btn_ask_ai_fix"))
        btn_ai.add_css_class("btn-ghost")
        btn_ai.connect("clicked", self._on_generate_ai_fix, f)
        actions.append(btn_ai)
        card.append(actions)
        return card

    # ── Network View ───────────────────────────────────────────────────────

    def _render_network(self, report: AuditReport) -> None:
        clear_box(self.network_content_box)
        net = report.network
        if not net:
            self.network_content_box.append(
                make_empty_state("network-transmit-receive-symbolic", t("net_empty_title"), t("net_empty_desc"))
            )
            return

        if net.leak_alerts:
            leak_card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
            leak_card.add_css_class("card-danger")
            leak_card.append(make_label(t("net_leaks_banner", count=len(net.leak_alerts)), css_classes=["card-title"]))
            for a in net.leak_alerts:
                row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
                row.add_css_class("data-row-alert")
                row.append(make_pill(a.severity.value.upper(), a.severity.value))
                col = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
                col.set_hexpand(True)
                col.append(make_label(f"{a.leak_type} — {a.source} → {a.destination}", css_classes=["card-title"]))
                col.append(make_label(f"{a.description}  ({a.redacted_sample})", css_classes=["dim-text"], selectable=True))
                row.append(col)
                leak_card.append(row)
            self.network_content_box.append(leak_card)
        else:
            ok_card = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
            ok_card.add_css_class("card-privacy")
            ok_card.append(make_pill("OK", "known"))
            ok_card.append(make_label(t("net_no_leaks", mode=net.capture_mode, sec=net.capture_duration_seconds), css_classes=["body-text"]))
            self.network_content_box.append(ok_card)

        meta_card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        meta_card.add_css_class("card")
        meta_card.append(make_label(t("net_dns_active", servers=", ".join(net.dns_servers) or "-"), css_classes=["card-title"]))
        for note in net.notes:
            meta_card.append(make_label(note, css_classes=["dim-text"]))
        if net.dns_queries_observed:
            fb = Gtk.FlowBox()
            fb.set_selection_mode(Gtk.SelectionMode.NONE)
            fb.set_row_spacing(6)
            fb.set_column_spacing(6)
            for domain in net.dns_queries_observed[:30]:
                fb.append(make_pill(domain))
            meta_card.append(fb)
        self.network_content_box.append(meta_card)

        conn_card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        conn_card.add_css_class("card")
        conn_card.append(make_label(t("net_conns_title", count=len(net.connections)), css_classes=["card-title"]))
        if not net.connections:
            conn_card.append(make_label(t("net_no_conns"), css_classes=["dim-text"]))
        for c in net.connections[:50]:
            row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
            row.add_css_class("data-row-alert" if c.suspicious_reason else "data-row")
            row.append(make_pill(t("net_dir_in") if c.direction == "inbound" else t("net_dir_out"), "low" if c.direction == "inbound" else "info"))
            col = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
            col.set_hexpand(True)
            col.append(make_label(f"{c.process_name} (PID {c.pid or '?'})  ·  {c.local_address}:{c.local_port} → {c.remote_address}:{c.remote_port}", css_classes=["body-text"], selectable=True))
            if c.suspicious_reason:
                col.append(make_label(c.suspicious_reason, css_classes=["warn-text"]))
            row.append(col)
            row.append(make_pill(t("net_scope_lan") if c.is_private_ip else t("net_scope_pub"), "info" if c.is_private_ip else "medium"))
            row.append(make_pill(t("net_enc_tls") if c.is_encrypted_protocol else t("net_enc_clear"), "known" if c.is_encrypted_protocol else "medium"))
            conn_card.append(row)
        self.network_content_box.append(conn_card)

        sock_card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        sock_card.add_css_class("card")
        sock_card.append(make_label(t("net_ports_title", count=len(net.listening_sockets)), css_classes=["card-title"]))
        if not net.listening_sockets:
            sock_card.append(make_label(t("net_no_ports"), css_classes=["dim-text"]))
        for s in net.listening_sockets[:50]:
            row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
            row.add_css_class("data-row")
            row.append(make_pill(s.protocol.upper()))
            lbl = make_label(f"{s.local_address}:{s.local_port}  —  {s.process_name} (PID {s.pid or '?'})", css_classes=["body-text"], selectable=True)
            lbl.set_hexpand(True)
            row.append(lbl)
            row.append(make_pill(t("net_exposed") if s.exposed_externally else t("net_localhost"), "high" if s.exposed_externally else "known"))
            sock_card.append(row)
        self.network_content_box.append(sock_card)

    # ── CVEs View ──────────────────────────────────────────────────────────

    def _render_cves(self, report: AuditReport) -> None:
        clear_box(self.cves_content_box)
        if not report.vulnerabilities:
            self.cves_content_box.append(make_empty_state("emblem-ok-symbolic", t("cves_empty_title"), t("cves_empty_desc")))
            return
        for v in report.vulnerabilities:
            row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
            row.add_css_class("data-row")
            row.append(make_pill(v.severity.value.upper(), v.severity.value))
            col = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=3)
            col.set_hexpand(True)
            col.append(make_label(f"{v.package_name} ({v.installed_version}) — {v.cve_id}", css_classes=["card-title"], selectable=True))
            col.append(make_label(v.summary, css_classes=["dim-text"]))
            row.append(col)
            if v.fixed_version:
                row.append(make_pill(t("cve_fix_version", ver=v.fixed_version), "known"))
            elif v.fix_available is True:
                row.append(make_pill(t("cve_fix_available"), "medium"))
            elif v.fix_available is False:
                row.append(make_pill(t("cve_no_fix_yet"), "info"))
            else:
                row.append(make_pill(t("cve_fix_unverified"), "info"))
            self.cves_content_box.append(row)

    # ── Command Audit Log View ─────────────────────────────────────────────

    def _on_log_filter_clicked(self, _btn: Gtk.Button | None, key: str) -> None:
        self._active_log_filter = key
        for k, chip in self._log_filter_chips.items():
            if k == key:
                chip.add_css_class("chip-active")
            else:
                chip.remove_css_class("chip-active")
        self._apply_log_filter()

    def _on_copy_log(self, *_args) -> None:
        if not self.current_report or not self.current_report.command_log:
            return
        lines = [
            f"#{e.index} [{e.phase}] [{e.kind.upper()}] "
            f"{'[SUDO] ' if e.use_sudo else ''}[{e.status.upper()}] ({e.duration_ms}ms, {e.output_lines}L) $ {e.command}"
            + (f"  # {e.note}" if e.note else "")
            for e in self.current_report.command_log
        ]
        display = Gdk.Display.get_default()
        if display is not None:
            display.get_clipboard().set("\n".join(lines))
            self.lbl_log_copy_status.set_text(t("log_copied"))

    def _render_log_view(self, report: AuditReport) -> None:
        self.lbl_log_copy_status.set_text("")
        entries = report.command_log
        self.btn_copy_log.set_sensitive(bool(entries))

        child = self.log_meta_pills.get_first_child()
        while child is not None:
            nxt = child.get_next_sibling()
            self.log_meta_pills.remove(child)
            child = nxt

        if not entries:
            self.log_kpi_total.set_text("--")
            self.log_kpi_ok.set_text("--")
            self.log_kpi_denied.set_text("--")
            self.log_kpi_duration.set_text("--")
            self.log_denied_banner.set_visible(False)
            self._apply_log_filter()
            return

        ok_n = sum(1 for e in entries if e.status == "ok")
        denied_n = sum(1 for e in entries if e.status == "denied")
        dur_txt = f"{report.scan_duration_seconds:.1f}s" if report.scan_duration_seconds else f"{sum(e.duration_ms for e in entries) / 1000:.1f}s"
        self.log_kpi_total.set_text(str(len(entries)))
        self.log_kpi_ok.set_text(str(ok_n))
        self.log_kpi_denied.set_text(str(denied_n))
        self.log_kpi_duration.set_text(dur_txt)

        self.log_meta_pills.append(
            make_pill(
                t("pill_mode_deep") if report.deep_scan else t("pill_mode_std"),
                "low" if report.deep_scan else "info",
            )
        )
        pkg_tot = report.metadata.get("packages_total")
        pkg_chk = report.metadata.get("packages_osv_checked")
        if pkg_tot is not None and pkg_chk is not None:
            self.log_meta_pills.append(
                make_pill(
                    t("log_pkg_coverage", checked=pkg_chk, total=pkg_tot),
                    "known" if (pkg_tot > 0 and pkg_chk >= pkg_tot) else "info",
                )
            )

        if denied_n > 0:
            self.log_denied_lbl.set_text(t("log_denied_hint", count=denied_n))
            self.log_denied_banner.set_visible(True)
        else:
            self.log_denied_banner.set_visible(False)

        self._apply_log_filter()

    def _apply_log_filter(self) -> None:
        clear_box(self.log_list_box)
        if not self.current_report or not self.current_report.command_log:
            self.log_list_box.append(
                make_empty_state("utilities-terminal-symbolic", t("log_empty_title"), t("log_empty_desc"))
            )
            return

        filt = self._active_log_filter
        query = self.search_log.get_text().strip().lower()
        filtered = []
        for e in self.current_report.command_log:
            if filt == "api":
                if e.kind != "api":
                    continue
            elif filt == "error":
                if e.status not in ("error", "timeout"):
                    continue
            elif filt != "all" and e.status != filt:
                continue
            if query and query not in f"{e.phase} {e.kind} {e.command} {e.note}".lower():
                continue
            filtered.append(e)

        if not filtered:
            self.log_list_box.append(
                make_empty_state("edit-find-symbolic", t("log_no_match_title"), t("log_no_match_desc"))
            )
            return

        kind_map = {
            "command": "CMD",
            "read_file": "FILE",
            "file_exists": "TEST",
            "command_exists": "TEST",
            "api": "API",
        }
        status_variant = {
            "ok": "known",
            "empty": "info",
            "denied": "medium",
            "error": "high",
            "timeout": "critical",
        }
        for e in filtered:
            row = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
            row.add_css_class("data-row-alert" if e.status in ("denied", "error", "timeout") else "data-row")

            top = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
            top.append(make_label(f"#{e.index}", wrap=False, css_classes=["dim-text"]))
            top.append(make_pill(e.phase or "-", "info"))
            top.append(make_pill(kind_map.get(e.kind, e.kind.upper()), "low" if e.kind == "api" else "info"))
            if e.use_sudo:
                top.append(make_pill("sudo", "medium"))
            top.append(make_pill(e.status.upper(), status_variant.get(e.status, "info")))

            spacer = Gtk.Box()
            spacer.set_hexpand(True)
            top.append(spacer)
            top.append(
                make_label(
                    f"{e.duration_ms} ms · {t('log_lines_fmt', n=e.output_lines)}",
                    wrap=False,
                    css_classes=["dim-text"],
                )
            )
            row.append(top)

            cmd_lbl = make_label(f"$ {e.command}", css_classes=["code-block"], selectable=True)
            row.append(cmd_lbl)
            if e.note and (e.status != "ok" or e.kind == "api"):
                row.append(make_label(e.note, css_classes=["dim-text"]))

            self.log_list_box.append(row)

    # ── Known Findings View ────────────────────────────────────────────────

    def _refresh_known_view(self) -> None:
        clear_box(self.known_content_box)
        store = load_known_store()
        self._set_nav_badge("known", len(store.active), ok=True)

        active_card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        active_card.add_css_class("card")
        active_card.append(make_label(t("known_active_title", count=len(store.active)), css_classes=["card-title"]))
        if not store.active:
            active_card.append(make_label(t("known_active_empty"), css_classes=["dim-text"]))
        for r in store.active:
            row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
            row.add_css_class("data-row")
            row.append(make_pill(t("sev_known_badge"), "known"))
            col = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
            col.set_hexpand(True)
            col.append(make_label(f"{r.title}  ({r.finding_id})", css_classes=["card-title"]))
            col.append(
                make_label(
                    f"{r.target_label} · {r.original_severity.value.upper()} · {r.acknowledged_at[:19]} · {r.reason or '-'}",
                    css_classes=["dim-text"],
                )
            )
            row.append(col)
            btn_rst = Gtk.Button(label=t("known_btn_reset"))
            btn_rst.add_css_class("btn-secondary")
            btn_rst.connect("clicked", self._on_reset_finding_clicked, r.finding_id, r.target_label)
            row.append(btn_rst)
            active_card.append(row)
        self.known_content_box.append(active_card)

        hist_card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        hist_card.add_css_class("card")
        hist_card.append(make_label(t("known_history_title", count=len(store.history)), css_classes=["card-title"]))
        if not store.history:
            hist_card.append(make_label(t("known_history_empty"), css_classes=["dim-text"]))
        for ev in store.history[:60]:
            row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
            row.add_css_class("data-row")
            is_ack = ev.action == "acknowledged"
            row.append(make_pill(t("known_ev_ack") if is_ack else t("known_ev_reset"), "known" if is_ack else "medium"))
            col = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
            col.set_hexpand(True)
            col.append(make_label(f"{ev.title or ev.finding_id}  ({ev.finding_id})", css_classes=["body-text"]))
            col.append(
                make_label(
                    f"{ev.timestamp[:19]} · {ev.target_label} · {ev.original_severity.value.upper()} · {ev.reason or '-'}",
                    css_classes=["dim-text"],
                )
            )
            row.append(col)
            hist_card.append(row)
        self.known_content_box.append(hist_card)

    # ── Privacy & Rollback View ────────────────────────────────────────────

    def _render_privacy_inspector(self, report: AuditReport) -> None:
        clear_box(self.privacy_inspector_box)
        self.privacy_inspector_box.append(make_label(t("priv_inspector_title"), css_classes=["card-title"]))
        scrub_rep = preview_ai_payload(report, self._get_ai_config())
        status_pill = make_pill(
            t("priv_blocked", reason=scrub_rep.block_reason) if scrub_rep.blocked else t("priv_safe"),
            "critical" if scrub_rep.blocked else "known",
        )
        self.privacy_inspector_box.append(status_pill)

        pills_fb = Gtk.FlowBox()
        pills_fb.set_selection_mode(Gtk.SelectionMode.NONE)
        pills_fb.set_row_spacing(6)
        pills_fb.set_column_spacing(6)
        pills_fb.append(make_pill(t("priv_total_masked", count=scrub_rep.total_redactions), "info"))
        for cat, cnt in scrub_rep.redactions_by_category.items():
            pills_fb.append(make_pill(f"{cat}: {cnt}", "known"))
        self.privacy_inspector_box.append(pills_fb)

        self.privacy_inspector_box.append(make_code_expander(t("priv_exp_json"), scrub_rep.scrubbed_text[:6000]))

    def _refresh_privacy_history_view(self) -> None:
        if self.current_report is None:
            clear_box(self.privacy_inspector_box)
            self.privacy_inspector_box.append(make_label(t("priv_inspector_title"), css_classes=["card-title"]))
            self.privacy_inspector_box.append(make_label(t("priv_empty_desc"), css_classes=["dim-text"]))

        clear_box(self.history_reports_box)
        self.history_reports_box.append(make_label(t("hist_reports_title"), css_classes=["card-title"]))
        saved = list_saved_reports()[:20]
        if not saved:
            self.history_reports_box.append(make_label(t("hist_reports_empty"), css_classes=["dim-text"]))
        for r in saved:
            row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
            row.add_css_class("data-row")
            row.append(make_pill(f"{r.security_score}/100 ({r.risk_grade})", "known" if r.security_score >= 75 else "medium"))
            col = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
            col.set_hexpand(True)
            col.append(make_label(f"{r.target_label} — {r.os_info.distro_name}", css_classes=["body-text"]))
            col.append(make_label(f"{r.created_at[:19]} · ID {r.report_id} · {len(r.findings)}", css_classes=["dim-text"]))
            row.append(col)
            btn_open = Gtk.Button(label=t("btn_open"))
            btn_open.add_css_class("btn-secondary")
            btn_open.connect("clicked", self._on_open_saved_report, r.report_id)
            row.append(btn_open)
            self.history_reports_box.append(row)

        clear_box(self.history_scripts_box)
        self.history_scripts_box.append(make_label(t("hist_scripts_title"), css_classes=["card-title"]))
        scripts = list_generated_scripts()[:20]
        if not scripts:
            self.history_scripts_box.append(make_label(t("hist_scripts_empty"), css_classes=["dim-text"]))
        for rec in scripts:
            row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
            row.add_css_class("data-row")
            row.append(make_pill(rec.ai_provider, "info"))
            lbl = make_label(
                f"{rec.script_id}.sh · {rec.target_label} ({rec.created_at[:19]}) · {len(rec.items)} item(s)",
                css_classes=["body-text"],
            )
            lbl.set_hexpand(True)
            row.append(lbl)
            btn_view = Gtk.Button(label=t("btn_view_script"))
            btn_view.add_css_class("btn-secondary")
            btn_view.connect("clicked", lambda _b, r=rec: self._show_script_dialog(r))
            row.append(btn_view)
            self.history_scripts_box.append(row)

    # ── Selection, Triage, AI Fix & Remediation Dialogs ────────────────────

    def _on_finding_toggled(self, chk: Gtk.CheckButton, fid: str) -> None:
        if chk.get_active():
            self.selected_findings.add(fid)
        else:
            self.selected_findings.discard(fid)
        self._update_selection_controls()

    def _on_select_all_fixable(self, *_args) -> None:
        if not self.current_report:
            return
        for f in self.current_report.findings:
            if not f.is_known:
                self.selected_findings.add(f.id)
                if f.id in self._finding_checkboxes:
                    self._finding_checkboxes[f.id].set_active(True)
        self._update_selection_controls()

    def _on_select_none(self, *_args) -> None:
        self.selected_findings.clear()
        for chk in self._finding_checkboxes.values():
            chk.set_active(False)
        self._update_selection_controls()

    def _update_selection_controls(self) -> None:
        n = len(self.selected_findings)
        self.lbl_selected_count.set_text(t("selected_count", count=n))
        self.btn_generate_script.set_sensitive(n > 0)

    def _make_modal(self, title: str, width: int, height: int) -> Gtk.Window:
        dlg = Gtk.Window(title=title, transient_for=self, modal=True)
        dlg.add_css_class("sentinux-dialog")
        if self._light_mode:
            dlg.add_css_class("sentinux-light")
        dlg.set_default_size(width, height)
        return dlg

    def _on_ack_finding_clicked(self, _btn: Gtk.Button, finding: Finding) -> None:
        if not self.current_report:
            return
        dlg = self._make_modal(t("dlg_ack_title"), 520, 270)
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        box.set_margin_top(20)
        box.set_margin_bottom(20)
        box.set_margin_start(20)
        box.set_margin_end(20)

        box.append(make_label(f"{finding.title} ({finding.id})", css_classes=["card-title"]))
        box.append(make_label(t("dlg_ack_desc"), css_classes=["dim-text"]))
        entry_reason = Gtk.Entry(placeholder_text=t("dlg_ack_reason_ph"))
        chk_global = make_check_button(t("dlg_ack_global"))
        box.append(entry_reason)
        box.append(chk_global)

        btns = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        btns.set_halign(Gtk.Align.END)
        btn_cancel = Gtk.Button(label=t("btn_cancel"))
        btn_cancel.add_css_class("btn-ghost")
        btn_cancel.connect("clicked", lambda *_: dlg.close())
        btn_ok = Gtk.Button(label=t("btn_confirm_known"))
        btn_ok.add_css_class("nav-cta")

        def _confirm(*_a) -> None:
            assert self.current_report is not None
            updated, _rule = acknowledge_report_finding(
                self.current_report.report_id,
                finding.id,
                reason=entry_reason.get_text().strip(),
                actor="desktop-gui",
                scope_all_targets=chk_global.get_active(),
            )
            dlg.close()
            self.render_report(updated)
            self._refresh_known_view()

        btn_ok.connect("clicked", _confirm)
        btns.append(btn_cancel)
        btns.append(btn_ok)
        box.append(btns)
        dlg.set_child(box)
        dlg.present()

    def _on_reset_finding_clicked(self, _btn: Gtk.Button, finding_id: str, target_label: str) -> None:
        report_id = self.current_report.report_id if self.current_report else None
        removed, updated = reset_report_finding(
            finding_id,
            target_label=target_label,
            report_id_or_path=report_id,
            reason="Reset via desktop UI",
            actor="desktop-gui",
        )
        if not removed:
            return
        if updated is not None:
            self.render_report(updated)
        self._refresh_known_view()

    def _on_generate_ai_fix(self, btn: Gtk.Button, finding: Finding) -> None:
        """Generate a reviewable Bash fix script for a single finding (strictly read-only)."""
        if not self.current_report:
            return
        self._persist_typed_key_if_requested()
        report = self.current_report
        ai_cfg = self._get_ai_config()
        use_ai = ai_cfg.provider != AIProviderType.NONE
        btn.set_sensitive(False)
        btn.set_label(t("btn_generating_ai"))

        def _worker() -> None:
            try:
                record = generate_remediation_script(
                    report, [finding.id], ai_config=ai_cfg, use_ai=use_ai
                )
                GLib.idle_add(self._on_script_generated_done, btn, t("btn_ask_ai_fix"), record, None)
            except Exception as exc:
                GLib.idle_add(self._on_script_generated_done, btn, t("btn_ask_ai_fix"), None, str(exc))

        threading.Thread(target=_worker, daemon=True).start()

    def _on_generate_selected_script(self, *_args) -> None:
        """Generate a combined, commented Bash script for all checked findings (strictly read-only)."""
        if not self.current_report or not self.selected_findings:
            return
        self._persist_typed_key_if_requested()
        report = self.current_report
        ids = list(self.selected_findings)
        ai_cfg = self._get_ai_config()
        use_ai = self.chk_prefer_ai_fix.get_active() and ai_cfg.provider != AIProviderType.NONE
        self.btn_generate_script.set_sensitive(False)
        self.btn_generate_script.set_label(t("btn_generating_script"))

        def _worker() -> None:
            try:
                record = generate_remediation_script(
                    report, ids, ai_config=ai_cfg, use_ai=use_ai
                )
                GLib.idle_add(
                    self._on_script_generated_done,
                    self.btn_generate_script,
                    t("btn_generate_script"),
                    record,
                    None,
                )
            except Exception as exc:
                GLib.idle_add(
                    self._on_script_generated_done,
                    self.btn_generate_script,
                    t("btn_generate_script"),
                    None,
                    str(exc),
                )

        threading.Thread(target=_worker, daemon=True).start()

    def _on_script_generated_done(
        self,
        btn: Gtk.Button,
        restore_label: str,
        record: GeneratedScriptRecord | None,
        error: str | None,
    ) -> bool:
        btn.set_sensitive(True)
        btn.set_label(restore_label)
        self._update_selection_controls()
        if error or record is None:
            self._show_info_dialog("Error", error or "Script generation failed.")
            return False
        self._render_inline_script_banner(record)
        self._refresh_privacy_history_view()
        self._show_script_dialog(record)
        return False

    def _render_inline_script_banner(self, record: GeneratedScriptRecord) -> None:
        clear_box(self.script_output_box)
        self.script_output_box.set_visible(True)
        row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        lbl = make_label(
            f"{record.script_id}.sh — {len(record.items)} item(s) ({record.script_path})",
            css_classes=["card-title"],
        )
        lbl.set_hexpand(True)
        btn_open = Gtk.Button(label=t("btn_view_script"))
        btn_open.add_css_class("btn-secondary")
        btn_open.connect("clicked", lambda *_: self._show_script_dialog(record))
        btn_save = Gtk.Button(label=t("btn_save_script"))
        btn_save.add_css_class("btn-ghost")
        btn_save.connect("clicked", lambda *_: self._save_script_to_home(record))
        row.append(lbl)
        row.append(btn_open)
        row.append(btn_save)
        self.script_output_box.append(row)

    def _copy_script_to_clipboard(self, text: str, status_lbl: Gtk.Label) -> None:
        display = Gdk.Display.get_default()
        if display is not None:
            display.get_clipboard().set(text)
            status_lbl.set_text(t("script_copied"))

    def _save_script_to_home(self, record: GeneratedScriptRecord) -> Path:
        out_path = Path.home() / f"sentinux-fix-{record.report_id}-{record.script_id[-4:]}.sh"
        out_path.write_text(record.script_content, encoding="utf-8")
        try:
            out_path.chmod(0o700)
        except OSError:
            pass
        self._show_info_dialog(t("script_saved_title"), t("script_saved_body", path=str(out_path)))
        return out_path

    def _show_script_dialog(self, record: GeneratedScriptRecord) -> None:
        dlg = self._make_modal(t("script_dialog_title"), 820, 620)
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        box.set_margin_top(20)
        box.set_margin_bottom(20)
        box.set_margin_start(20)
        box.set_margin_end(20)

        box.append(make_label(t("script_run_hint"), css_classes=["body-text"]))
        cmd_hint = make_label(
            f"bash {record.script_path}\nsudo bash {record.script_path} --apply",
            css_classes=["code-block"],
            selectable=True,
        )
        box.append(cmd_hint)

        sc = Gtk.ScrolledWindow()
        sc.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.AUTOMATIC)
        sc.set_propagate_natural_width(False)
        sc.set_propagate_natural_height(False)
        sc.set_vexpand(True)
        sc.set_hexpand(True)
        sc.set_child(make_label(record.script_content, css_classes=["code-block"], selectable=True))
        box.append(sc)

        footer = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        status_lbl = make_label("", css_classes=["dim-text"])
        status_lbl.set_hexpand(True)

        btn_copy = Gtk.Button(label=t("btn_copy_script"))
        btn_copy.add_css_class("btn-secondary")
        btn_copy.connect("clicked", lambda *_: self._copy_script_to_clipboard(record.script_content, status_lbl))

        btn_save = Gtk.Button(label=t("btn_save_script"))
        btn_save.add_css_class("nav-cta")
        btn_save.connect("clicked", lambda *_: self._save_script_to_home(record))

        btn_close = Gtk.Button(label=t("btn_close"))
        btn_close.add_css_class("btn-ghost")
        btn_close.connect("clicked", lambda *_: dlg.close())

        footer.append(status_lbl)
        footer.append(btn_copy)
        footer.append(btn_save)
        footer.append(btn_close)
        box.append(footer)
        dlg.set_child(box)
        dlg.present()

    def _on_open_saved_report(self, _btn: Gtk.Button, report_id: str) -> None:
        try:
            rep = load_report(report_id)
            self.render_report(rep)
            self._navigate("dashboard")
        except Exception as exc:
            self._show_info_dialog("Error", str(exc))

    def _on_export_markdown(self, *_args) -> None:
        if not self.current_report:
            return
        out_path = Path.home() / f"sentinux-report-{self.current_report.report_id}.md"
        out_path.write_text(export_report_markdown(self.current_report), encoding="utf-8")
        self._show_info_dialog(t("msg_export_title"), t("msg_export_body", path=str(out_path)))

    def _show_info_dialog(self, title: str, message: str) -> bool:
        dlg = self._make_modal(title, 480, 190)
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        box.set_margin_top(20)
        box.set_margin_bottom(20)
        box.set_margin_start(20)
        box.set_margin_end(20)
        box.append(make_label(message, css_classes=["body-text"], selectable=True))
        btn = Gtk.Button(label=t("btn_close"))
        btn.add_css_class("btn-secondary")
        btn.set_halign(Gtk.Align.END)
        btn.connect("clicked", lambda *_: dlg.close())
        box.append(btn)
        dlg.set_child(box)
        dlg.present()
        return False


_VALID_GUI_PAGES = {
    "dashboard",
    "hardware",
    "scan",
    "findings",
    "network",
    "cves",
    "log",
    "known",
    "monitoring",
    "privacy",
}


class SentinuxApplication(Gtk.Application):
    def __init__(self, initial_page: str | None = None) -> None:
        super().__init__(
            application_id="io.github.sentinux.Desktop",
            flags=Gio.ApplicationFlags.HANDLES_COMMAND_LINE,
        )
        self._pending_page: str | None = initial_page if initial_page in _VALID_GUI_PAGES else None

    def _open_window(self, page: str | None = None) -> None:
        win = self.props.active_window
        created = False
        if not win:
            win = SentinuxWindow(self)
            created = True
        elif isinstance(win, SentinuxWindow):
            saved = list_saved_reports()
            if saved and (win.current_report is None or win.current_report.report_id != saved[0].report_id):
                win.render_report(saved[0])
        if isinstance(win, SentinuxWindow) and page in _VALID_GUI_PAGES:
            win._navigate(page)
        elif not created and isinstance(win, SentinuxWindow):
            win._refresh_monitoring_view()
        win.present()

    def do_activate(self) -> None:
        self._open_window(self._pending_page)
        self._pending_page = None

    def do_command_line(self, command_line) -> int:
        args = command_line.get_arguments()
        target_page = self._pending_page
        for idx, arg in enumerate(args):
            if arg == "--page" and idx + 1 < len(args):
                cand = args[idx + 1].strip().lower()
                if cand in _VALID_GUI_PAGES:
                    target_page = cand
            elif arg.startswith("--page="):
                cand = arg.split("=", 1)[1].strip().lower()
                if cand in _VALID_GUI_PAGES:
                    target_page = cand
        self._open_window(target_page)
        self._pending_page = None
        return 0


def run_gtk_app(initial_page: str | None = None) -> int:
    app = SentinuxApplication(initial_page=initial_page)
    argv = ["sentinux-gui"]
    if initial_page and initial_page in _VALID_GUI_PAGES:
        argv.extend(["--page", initial_page])
    return app.run(argv)
