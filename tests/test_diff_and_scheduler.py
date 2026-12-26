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
    format_watch_notification,
    load_schedule_config,
    save_schedule_config,
    send_desktop_notification,
)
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

    title, body, urgency = format_watch_notification(AuditReport(security_score=60, risk_grade="C", diff=d))
    assert urgency == "critical"
    assert "Régression" in title
    assert "nouvelle(s)" in body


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
