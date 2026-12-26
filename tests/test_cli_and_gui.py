"""Tests for CLI commands (full GUI parity, read-only scripts, privacy-check) and native GTK 4 GUI checks."""

import json
import re
from pathlib import Path

from typer.testing import CliRunner

from sentinux.audit_service import run_full_audit
from sentinux.cli import app as cli_app
from sentinux.gui import check_gui_available
from sentinux.models import AIConfig, AIProviderType, AuditOptions, TargetConfig
from tests.conftest import FakeExecutor

runner = CliRunner()
ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")


def _plain(text: str) -> str:
    return ANSI_RE.sub("", text)


def test_cli_version_and_help():
    res = runner.invoke(cli_app, ["version"])
    assert res.exit_code == 0
    assert "Sentinux v" in res.stdout

    help_res = runner.invoke(cli_app, ["--help"])
    assert help_res.exit_code == 0
    out = _plain(help_res.stdout)
    for cmd in (
        "audit",
        "show",
        "log",
        "reports",
        "network",
        "sysinfo",
        "script",
        "scripts",
        "script-show",
        "ack",
        "known",
        "reset-known",
        "providers",
        "privacy-check",
        "key-set",
        "key-status",
        "key-delete",
        "model",
        "diff",
        "schedule",
        "watch-run",
        "tray",
        "lang",
        "gui",
    ):
        assert cmd in out
    assert "web" not in out
    assert "rollback" not in out


def test_cli_audit_and_subcommands_expose_full_gui_options():
    wide = {"COLUMNS": "160"}
    audit_help = _plain(runner.invoke(cli_app, ["audit", "--help"], env=wide).stdout)
    for flag in (
        "--ssh",
        "--ssh-port",
        "--ssh-key",
        "--ssh-password",
        "--ask-ssh-pass",
        "--sudo",
        "--sudo-password",
        "--ask-sudo-pass",
        "--ai-provider",
        "--ai-model",
        "--ai-url",
        "--ai-key",
        "--ai-auth-header",
        "--ai-auth-scheme",
        "--no-scrub",
        "--strict-cloud",
        "--no-strict-cloud",
        "--no-hardening",
        "--no-containers",
        "--no-hygiene",
        "--no-packages",
        "--no-cve",
        "--no-network",
        "--deep",
        "--deep-scan",
        "--show-commands",
        "--network-capture",
        "--export-md",
        "--output-script",
        "--interactive-script",
        "--lang",
        "--accept-risk",
    ):
        assert flag in audit_help, f"Missing {flag} in audit --help"

    prov_help = _plain(runner.invoke(cli_app, ["providers", "--help"], env=wide).stdout)
    assert "--ai-auth-header" in prov_help
    assert "--ai-auth-scheme" in prov_help
    assert "--provider" in prov_help
    assert "--test" in prov_help

    script_help = _plain(runner.invoke(cli_app, ["script", "--help"], env=wide).stdout)
    for flag in ("--ai-auth-header", "--ai-auth-scheme", "--no-ai", "--no-scrub", "--strict-cloud", "--lang"):
        assert flag in script_help, f"Missing {flag} in script --help"

    net_help = _plain(runner.invoke(cli_app, ["network", "--help"], env=wide).stdout)
    for flag in ("--ssh-password", "--ask-ssh-pass", "--sudo-password", "--ask-sudo-pass"):
        assert flag in net_help, f"Missing {flag} in network --help"

    sys_help = _plain(runner.invoke(cli_app, ["sysinfo", "--help"], env=wide).stdout)
    for flag in ("--ssh-password", "--ask-ssh-pass", "--sudo-password", "--ask-sudo-pass", "--json"):
        assert flag in sys_help, f"Missing {flag} in sysinfo --help"

    show_help = _plain(runner.invoke(cli_app, ["show", "--help"], env=wide).stdout)
    assert "--commands" in show_help

    log_help = _plain(runner.invoke(cli_app, ["log", "--help"], env=wide).stdout)
    for flag in ("--phase", "--status", "--search", "--json"):
        assert flag in log_help, f"Missing {flag} in log --help"

    watch_help = _plain(runner.invoke(cli_app, ["watch-run", "--help"], env=wide).stdout)
    assert "--deep" in watch_help

    tray_help = _plain(runner.invoke(cli_app, ["tray", "--help"], env=wide).stdout)
    for flag in ("--status", "--enable", "--stop"):
        assert flag in tray_help, f"Missing {flag} in tray --help"

    sched_en_help = _plain(runner.invoke(cli_app, ["schedule", "enable", "--help"], env=wide).stdout)
    assert "--tray" in sched_en_help and "--no-tray" in sched_en_help

    gui_help = _plain(runner.invoke(cli_app, ["gui", "--help"], env=wide).stdout)
    assert "--page" in gui_help


def test_gui_reports_clear_message_on_headless_server(monkeypatch):
    monkeypatch.delenv("DISPLAY", raising=False)
    monkeypatch.delenv("WAYLAND_DISPLAY", raising=False)
    ok, msg = check_gui_available()
    assert ok is False
    assert "serveur/SSH" in msg


def test_cli_show_script_show_lang_and_privacy_check(tmp_path: Path):
    ex = FakeExecutor(
        files={
            "/etc/os-release": 'ID=ubuntu\nPRETTY_NAME="Ubuntu 24.04"\n',
            "/etc/passwd": "root:x:0:0:root:/root:/bin/bash\n",
            "/etc/ssh/sshd_config": "PermitRootLogin yes\n",
        },
    )
    report = run_full_audit(
        TargetConfig(),
        AIConfig(provider=AIProviderType.NONE),
        AuditOptions(
            include_packages=False,
            include_cve_lookup=False,
            include_network=False,
            ask_ai=False,
            risk_acknowledged=True,
        ),
        executor=ex,
    )

    # show latest with filters, details, commands, all sections, and Markdown export
    md_out = tmp_path / "exported.md"
    show_res = runner.invoke(
        cli_app,
        ["show", "latest", "--severity", "high", "--search", "ssh", "--details", "--cves", "--commands", "--export-md", str(md_out)],
    )
    assert show_res.exit_code == 0
    assert "PermitRootLogin" in show_res.stdout or "ssh-permit-root-login" in show_res.stdout
    assert "Journal des commandes" in show_res.stdout
    assert md_out.is_file()
    md_text = md_out.read_text(encoding="utf-8")
    assert "# Rapport d'audit de sécurité Sentinux" in md_text
    assert "## Journal des commandes lancées" in md_text

    # dedicated `sentinux log` command (table + JSON)
    log_res = runner.invoke(cli_app, ["log", "latest", "--phase", "hardening"])
    assert log_res.exit_code == 0
    assert "Journal des commandes lancées" in log_res.stdout

    log_json_res = runner.invoke(cli_app, ["log", "latest", "--json"])
    assert log_json_res.exit_code == 0
    log_items = json.loads(log_json_res.stdout)
    assert isinstance(log_items, list) and len(log_items) >= 5
    assert all("command" in item and "phase" in item and "status" in item for item in log_items)

    # privacy-check using 'latest'
    res = runner.invoke(cli_app, ["privacy-check", "latest", "--ai-provider", "openai"])
    assert res.exit_code == 0
    assert "Inspecteur de Confidentialité IA" in res.stdout
    assert "SÛR" in res.stdout

    # script generation + script-show latest & --save
    sc_res = runner.invoke(cli_app, ["script", report.report_id, "--all", "--stdout"])
    assert sc_res.exit_code == 0
    assert "#!/usr/bin/env bash" in sc_res.stdout
    assert "PermitRootLogin no" in sc_res.stdout

    copied_script = tmp_path / "copy-fix.sh"
    show_sc = runner.invoke(cli_app, ["script-show", "latest", "--save", str(copied_script)])
    assert show_sc.exit_code == 0
    assert copied_script.is_file()
    assert "PermitRootLogin no" in copied_script.read_text(encoding="utf-8")

    # lang command get / set / invalid
    l_set = runner.invoke(cli_app, ["lang", "es"])
    assert l_set.exit_code == 0
    assert "Español" in l_set.stdout

    l_get = runner.invoke(cli_app, ["lang"])
    assert l_get.exit_code == 0
    assert "es" in l_get.stdout

    l_bad = runner.invoke(cli_app, ["lang", "zz"])
    assert l_bad.exit_code == 1


def test_cli_sysinfo_json():
    res = runner.invoke(cli_app, ["sysinfo", "--json"])
    assert res.exit_code == 0
    data = json.loads(res.stdout)
    assert "hostname" in data
    assert "cpu_cores" in data
    assert "ram_total_gb" in data


def test_cli_model_set_show_and_reset():
    m_empty = runner.invoke(cli_app, ["model"])
    assert m_empty.exit_code == 0
    assert "dernier modèle sorti" in m_empty.stdout

    m_set = runner.invoke(cli_app, ["model", "gemini", "gemini-2.5-pro"])
    assert m_set.exit_code == 0
    assert "gemini-2.5-pro" in m_set.stdout

    m_show = runner.invoke(cli_app, ["model"])
    assert m_show.exit_code == 0
    assert "gemini" in m_show.stdout
    assert "gemini-2.5-pro" in m_show.stdout

    m_rst = runner.invoke(cli_app, ["model", "gemini", "--reset"])
    assert m_rst.exit_code == 0
    assert "réinitialisé" in m_rst.stdout

    m_after = runner.invoke(cli_app, ["model", "gemini"])
    assert m_after.exit_code == 0
    assert "auto" in m_after.stdout
