"""End-to-end tests for known/accepted findings triage, persistence across audits, reset, and history."""

from typer.testing import CliRunner

from sentinux.audit_service import (
    acknowledge_report_finding,
    export_report_markdown,
    reset_report_finding,
    run_full_audit,
)
from sentinux.cli import app as cli_app
from sentinux.executors.base import CommandResult
from sentinux.known_findings import load_known_store
from sentinux.models import AIConfig, AIProviderType, AuditOptions, Severity, TargetConfig
from tests.conftest import FakeExecutor

runner = CliRunner()


def _make_vulnerable_executor(label: str = "local") -> FakeExecutor:
    return FakeExecutor(
        label=label,
        files={
            "/etc/os-release": 'ID=ubuntu\nID_LIKE=debian\nPRETTY_NAME="Ubuntu 24.04 LTS"\n',
            "/etc/ssh/sshd_config": "PermitRootLogin yes\n",
            "/etc/passwd": "root:x:0:0:root:/root:/bin/bash\n",
            "/sys/module/apparmor/parameters/enabled": "Y\n",
            "/etc/apt/apt.conf.d/20auto-upgrades": 'APT::Periodic::Unattended-Upgrade "1";\n',
        },
        commands={
            "uname -r": CommandResult("uname", 0, "6.8.0\nx86_64\nmy-pc\n1000\n", ""),
            "for cmd in apt-get": CommandResult("tools", 0, "apt-get\nufw\naa-status\nsudo\n", ""),
            "systemctl is-active ssh": CommandResult("ssh", 0, "active\n", ""),
            "sshd -T": CommandResult("sshd", 1, "", "denied"),
            "ufw status": CommandResult("ufw", 0, "Status: active\n", ""),
            "dpkg -s unattended-upgrades": CommandResult("dpkg", 0, "yes\n", ""),
        },
    )


def test_acknowledge_persists_across_next_audit_and_reset_restores_severity():
    opts = AuditOptions(
        include_packages=False,
        include_cve_lookup=False,
        include_network=False,
        ask_ai=True,
        risk_acknowledged=True,
    )
    ai_none = AIConfig(provider=AIProviderType.NONE)

    # 1. First audit detects ssh-permit-root-login as CRITICAL
    report1 = run_full_audit(
        TargetConfig(), ai_none, opts, executor=_make_vulnerable_executor("local")
    )
    f1 = next(f for f in report1.findings if f.id == "ssh-permit-root-login")
    assert f1.severity == Severity.CRITICAL
    assert f1.is_known is False
    score_before = report1.security_score

    # 2. User validates the finding as known (non-critical) with a reason
    updated_report, rule = acknowledge_report_finding(
        report1.report_id,
        "ssh-permit-root-login",
        reason="Accès root volontaire sur VM de labo isolée",
    )
    assert rule.original_severity == Severity.CRITICAL
    f1_updated = next(f for f in updated_report.findings if f.id == "ssh-permit-root-login")
    assert f1_updated.severity == Severity.KNOWN
    assert f1_updated.original_severity == Severity.CRITICAL
    assert f1_updated.is_known is True
    assert f1_updated.known_reason == "Accès root volontaire sur VM de labo isolée"
    assert updated_report.security_score > score_before

    md = export_report_markdown(updated_report)
    assert "[CONNU]" in md
    assert "VM de labo isolée" in md

    # 3. Second audit on the same target STILL reports the finding, with flag KNOWN (not CRITICAL)
    report2 = run_full_audit(
        TargetConfig(), ai_none, opts, executor=_make_vulnerable_executor("local")
    )
    f2 = next(f for f in report2.findings if f.id == "ssh-permit-root-login")
    assert f2.severity == Severity.KNOWN
    assert f2.is_known is True
    assert f2.original_severity == Severity.CRITICAL
    assert f2.known_reason == "Accès root volontaire sur VM de labo isolée"
    assert report2.security_score == updated_report.security_score

    # 4. Different server target is NOT affected by local rule
    report_other = run_full_audit(
        TargetConfig(), ai_none, opts, executor=_make_vulnerable_executor("ssh://prod:22")
    )
    f_other = next(f for f in report_other.findings if f.id == "ssh-permit-root-login")
    assert f_other.severity == Severity.CRITICAL
    assert f_other.is_known is False

    # 5. Reset the known finding -> restored immediately AND re-evaluated as CRITICAL on next audit
    removed, restored = reset_report_finding(
        "ssh-permit-root-login",
        target_label="local",
        report_id_or_path=report2.report_id,
        reason="Je veux sécuriser SSH maintenant",
    )
    assert removed is True
    assert restored is not None
    f2_restored = next(f for f in restored.findings if f.id == "ssh-permit-root-login")
    assert f2_restored.severity == Severity.CRITICAL
    assert f2_restored.is_known is False
    assert restored.security_score == score_before

    report3 = run_full_audit(
        TargetConfig(), ai_none, opts, executor=_make_vulnerable_executor("local")
    )
    f3 = next(f for f in report3.findings if f.id == "ssh-permit-root-login")
    assert f3.severity == Severity.CRITICAL
    assert f3.is_known is False

    # 6. Full history preserves BOTH acknowledged and reset events
    store = load_known_store()
    assert len(store.active) == 0
    assert len(store.history) == 2
    assert store.history[0].action == "reset"
    assert store.history[1].action == "acknowledged"
    assert store.history[1].original_severity == Severity.CRITICAL


def test_cli_known_findings_workflow():
    opts = AuditOptions(
        include_packages=False,
        include_cve_lookup=False,
        include_network=False,
        ask_ai=False,
        risk_acknowledged=True,
    )
    report = run_full_audit(
        TargetConfig(),
        AIConfig(provider=AIProviderType.NONE),
        opts,
        executor=_make_vulnerable_executor("local"),
    )

    cli_ack = runner.invoke(
        cli_app,
        ["ack", report.report_id, "ssh-permit-root-login", "--reason", "Test CLI", "--all-targets"],
    )
    assert cli_ack.exit_code == 0
    assert "CONNU" in cli_ack.stdout

    cli_known = runner.invoke(cli_app, ["known", "--history"])
    assert cli_known.exit_code == 0
    assert "ssh-permit-root-login" in cli_known.stdout
    assert "VALIDÉ" in cli_known.stdout

    cli_reset = runner.invoke(
        cli_app,
        ["reset-known", "ssh-permit-root-login", "--target", "*", "--report", report.report_id],
    )
    assert cli_reset.exit_code == 0
    assert "réinitialisée" in cli_reset.stdout
    assert len(load_known_store().history) == 2
