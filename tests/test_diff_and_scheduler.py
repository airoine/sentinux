"""Tests for automatic baseline diff engine, systemd --user scheduler, and desktop notifications."""

from unittest.mock import MagicMock, patch

from typer.testing import CliRunner

from sentinux.audit_service import run_full_audit
from sentinux.cli import app as cli_app
from sentinux.diff_engine import compute_audit_diff
from sentinux.models import (
    AIConfig,
    AIProviderType,
    AuditOptions,
    AuditReport,
    Finding,
    ListeningSocket,
    NetworkAuditResult,
    PackageVulnerability,
    ScheduleConfig,
    Severity,
    TargetConfig,
)
from sentinux.scheduler import (
    build_systemd_units,
    build_tray_autostart_desktop,
    build_tray_systemd_unit,
    format_watch_notification,
    load_schedule_config,
    save_schedule_config,
    send_desktop_notification,
)
from sentinux.tray import build_tray_menu_model, detect_tray_environment, resolve_tray_icon
from tests.conftest import FakeExecutor

runner = CliRunner()


def test_compute_audit_diff_detects_regressions_and_fixes():
    prev = AuditReport(
        report_id="rep-old",
        security_score=85,
        risk_grade="B",
        findings=[
            Finding(id="old-fixed", category="ssh", severity=Severity.MEDIUM, title="Old issue", summary="s"),
            Finding(id="escalated-one", category="kernel", severity=Severity.LOW, title="Sysctl", summary="s"),
        ],
        network=NetworkAuditResult(
            listening_sockets=[
                ListeningSocket(protocol="tcp", local_address="0.0.0.0", local_port=22, exposed_externally=True, process_name="sshd")
            ]
        ),
    )
    curr = AuditReport(
        report_id="rep-new",
        security_score=60,
        risk_grade="C",
        findings=[
            Finding(id="escalated-one", category="kernel", severity=Severity.HIGH, title="Sysctl", summary="s"),
            Finding(id="brand-new-crit", category="containers", severity=Severity.CRITICAL, title="Privileged container", summary="s"),
            Finding(id="accepted-known", category="services", severity=Severity.KNOWN, is_known=True, title="Avahi", summary="s"),
        ],
        vulnerabilities=[
            PackageVulnerability(package_name="openssl", installed_version="3.0", cve_id="CVE-2026-9999", severity=Severity.HIGH)
        ],
        network=NetworkAuditResult(
            listening_sockets=[
                ListeningSocket(protocol="tcp", local_address="0.0.0.0", local_port=22, exposed_externally=True, process_name="sshd"),
                ListeningSocket(protocol="tcp", local_address="0.0.0.0", local_port=5432, exposed_externally=True, process_name="postgres"),
            ]
        ),
    )

    d = compute_audit_diff(curr, prev)
    assert d.previous_report_id == "rep-old"
    assert d.score_delta == -25
    assert d.new_findings == ["brand-new-crit"]  # KNOWN is excluded from regressions
    assert d.resolved_findings == ["old-fixed"]
    assert len(d.severity_escalations) == 1
    assert len(d.new_exposed_ports) == 1 and "5432" in d.new_exposed_ports[0]
    assert len(d.new_cves) == 1 and "CVE-2026-9999" in d.new_cves[0]
    assert d.has_regressions is True

    from sentinux.i18n import reset_active_language_cache, set_active_language

    try:
        set_active_language("fr", persist=False)
        title_fr, body_fr, urgency = format_watch_notification(AuditReport(security_score=60, risk_grade="C", diff=d))
        assert urgency == "critical"
        assert "Régression" in title_fr
        assert "nouvelle(s)" in body_fr

        set_active_language("en", persist=False)
        title_en, body_en, urgency_en = format_watch_notification(AuditReport(security_score=60, risk_grade="C", diff=d))
        assert urgency_en == "critical"
        assert "Security regression" in title_en
        assert "new finding(s)" in body_en
    finally:
        reset_active_language_cache()


def test_diff_ignores_ephemeral_udp_rotation_but_tracks_tcp_and_fixed_udp():
    prev = AuditReport(
        report_id="rep-1",
        security_score=80,
        risk_grade="B",
        network=NetworkAuditResult(
            listening_sockets=[
                ListeningSocket(protocol="udp", local_address="*", local_port=50279, exposed_externally=True, process_name="firefox-bin"),
                ListeningSocket(protocol="udp", local_address="0.0.0.0", local_port=5353, exposed_externally=True, process_name="avahi-daemon"),
            ]
        ),
    )
    curr_same = AuditReport(
        report_id="rep-2",
        security_score=80,
        risk_grade="B",
        network=NetworkAuditResult(
            listening_sockets=[
                ListeningSocket(protocol="udp", local_address="*", local_port=52379, exposed_externally=True, process_name="firefox-bin"),
                ListeningSocket(protocol="udp", local_address="0.0.0.0", local_port=5353, exposed_externally=True, process_name="avahi-daemon"),
            ]
        ),
    )
    d_clean = compute_audit_diff(curr_same, prev)
    assert d_clean.new_exposed_ports == []
    assert d_clean.closed_exposed_ports == []
    assert d_clean.has_regressions is False

    # High TCP port and fixed UDP port (< 32768) must still trigger regressions
    curr_reg = AuditReport(
        report_id="rep-3",
        security_score=80,
        risk_grade="B",
        network=NetworkAuditResult(
            listening_sockets=[
                ListeningSocket(protocol="udp", local_address="0.0.0.0", local_port=5353, exposed_externally=True, process_name="avahi-daemon"),
                ListeningSocket(protocol="udp", local_address="0.0.0.0", local_port=161, exposed_externally=True, process_name="snmpd"),
                ListeningSocket(protocol="tcp", local_address="0.0.0.0", local_port=44444, exposed_externally=True, process_name="nc"),
            ]
        ),
    )
    d_reg = compute_audit_diff(curr_reg, prev)
    assert len(d_reg.new_exposed_ports) == 2
    assert d_reg.has_regressions is True


def test_consecutive_audits_auto_populate_diff_and_cli_diff_works():
    opts = AuditOptions(
        include_packages=False,
        include_cve_lookup=False,
        include_network=False,
        include_containers=False,
        include_hygiene=False,
        ask_ai=False,
        risk_acknowledged=True,
    )
    ex1 = FakeExecutor(
        files={
            "/etc/os-release": 'ID=fedora\nPRETTY_NAME="Fedora Linux 41"\n',
            "/etc/passwd": "root:x:0:0:root:/root:/bin/bash\n",
            "/etc/ssh/sshd_config": "PermitRootLogin no\n",
        }
    )
    rep1 = run_full_audit(TargetConfig(), AIConfig(provider=AIProviderType.NONE), opts, executor=ex1)
    assert rep1.diff is None

    ex2 = FakeExecutor(
        files={
            "/etc/os-release": 'ID=fedora\nPRETTY_NAME="Fedora Linux 41"\n',
            "/etc/passwd": "root:x:0:0:root:/root:/bin/bash\n",
            "/etc/ssh/sshd_config": "PermitRootLogin yes\n",
        }
    )
    rep2 = run_full_audit(TargetConfig(), AIConfig(provider=AIProviderType.NONE), opts, executor=ex2)
    assert rep2.diff is not None
    assert rep2.diff.previous_report_id == rep1.report_id
    assert "ssh-permit-root-login" in rep2.diff.new_findings
    assert rep2.diff.has_regressions is True

    cli_res = runner.invoke(cli_app, ["diff", rep2.report_id, rep1.report_id])
    assert cli_res.exit_code == 0
    assert "Évolution depuis l'audit précédent" in cli_res.stdout
    assert "ssh-permit-root-login" in cli_res.stdout


def test_systemd_units_and_desktop_notification_fallbacks():
    svc, timer = build_systemd_units("weekly", exec_cmd="/usr/bin/sentinux")
    assert "ExecStart=/usr/bin/sentinux watch-run" in svc
    assert "Type=oneshot" in svc
    assert "OnCalendar=weekly" in timer
    assert "Persistent=true" in timer

    cfg = ScheduleConfig(enabled=True, cadence="weekly", notify_desktop=True, notify_only_regressions=True)
    save_schedule_config(cfg)
    reloaded = load_schedule_config()
    assert reloaded.cadence == "weekly" and reloaded.enabled is True

    # Test notify-send path
    ok_proc = MagicMock(returncode=0, stdout="", stderr="")
    with patch("shutil.which", side_effect=lambda cmd: "/usr/bin/notify-send" if cmd == "notify-send" else None):
        with patch("subprocess.run", return_value=ok_proc) as run_mock:
            ok, msg = send_desktop_notification("Test Title", "Test Body", urgency="critical")
    assert ok is True
    assert "notify-send" in msg
    assert run_mock.call_args[0][0][0] == "notify-send"

    # Test gdbus fallback (works on Fedora/Ubuntu/Debian even without libnotify-bin)
    with patch("shutil.which", side_effect=lambda cmd: "/usr/bin/gdbus" if cmd == "gdbus" else None):
        with patch("subprocess.run", return_value=ok_proc) as run_mock:
            ok, msg = send_desktop_notification("Test Title", "Test Body", urgency="normal")
    assert ok is True
    assert "D-Bus" in msg
    assert run_mock.call_args[0][0][0] == "gdbus"

    st_res = runner.invoke(cli_app, ["schedule", "status"])
    assert st_res.exit_code == 0
    assert "Surveillance Planifiée Sentinux" in st_res.stdout


def test_tray_menu_model_units_and_desktop_hints(monkeypatch):
    tray_svc = build_tray_systemd_unit(exec_cmd="/usr/bin/sentinux")
    assert "ExecStart=/usr/bin/sentinux tray" in tray_svc
    assert "graphical-session.target" in tray_svc

    auto_desktop = build_tray_autostart_desktop(exec_cmd="/usr/bin/sentinux")
    assert "Exec=/usr/bin/sentinux tray" in auto_desktop
    assert "Icon=sentinux" in auto_desktop

    icon_name, _theme_path = resolve_tray_icon()
    assert icon_name in ("sentinux", "security-high-symbolic")

    # Menu model with report + regression + active schedule
    rep = AuditReport(
        report_id="rep-tray",
        security_score=55,
        risk_grade="D",
        findings=[Finding(id="f1", category="ssh", severity=Severity.HIGH, title="SSH", summary="s")],
    )
    sched_st = {
        "enabled": True,
        "systemd_active": True,
        "cadence": "daily",
        "next_trigger": "Sun 2026-12-27 00:05:00 CET",
    }
    sni_status, tooltip, items = build_tray_menu_model(rep, sched_st, lang="fr")
    assert sni_status == "NeedsAttention"
    assert "55/100" in tooltip
    assert "2026-12-27 00:05" in tooltip
    actions = {it.action for it in items if it.action}
    assert {"open_dashboard", "run_quick", "run_deep", "open_monitoring", "open_log", "refresh", "quit"} <= actions

    # Running audit disables audit trigger actions
    _st2, _tip2, items_run = build_tray_menu_model(rep, sched_st, running_audit=True, lang="en")
    quick_item = next(it for it in items_run if it.action == "run_quick")
    deep_item = next(it for it in items_run if it.action == "run_deep")
    assert quick_item.enabled is False and deep_item.enabled is False

    # Vanilla GNOME without watcher gives actionable Fedora/Debian extension hint
    monkeypatch.setenv("DISPLAY", ":0")
    monkeypatch.setenv("XDG_CURRENT_DESKTOP", "GNOME")
    with patch("sentinux.tray._dbus_name_has_owner", return_value=False):
        env = detect_tray_environment(lang="en")
    assert env["watcher_active"] is False
    assert "gnome-shell-extension-appindicator" in env["hint"]

    tray_cli = runner.invoke(cli_app, ["tray", "--status"])
    assert tray_cli.exit_code == 0
    assert "StatusNotifierItem" in tray_cli.stdout
