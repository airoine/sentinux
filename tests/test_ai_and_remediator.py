"""Tests for AI analyzer, AI remediation safety filtering, model discovery, and read-only Bash script generation."""

import json
import os
import subprocess
from pathlib import Path
from unittest.mock import MagicMock, patch

from sentinux.ai.analyzer import (
    _build_report_digest,
    analyze_report_with_ai,
    generate_ai_remediation,
    preview_ai_payload,
)
from sentinux.ai.provider import list_available_models, resolve_default_or_latest_model
from sentinux.config import (
    clear_saved_ai_model_pref,
    get_saved_ai_model,
    get_saved_ai_provider,
    load_default_ai_config,
    save_ai_model_pref,
)
from sentinux.models import (
    AIConfig,
    AIProviderType,
    AuditReport,
    DistroFamily,
    Finding,
    ListeningSocket,
    NetworkAuditResult,
    OSInfo,
    RemediationAction,
    RiskLevel,
    Severity,
    TargetMode,
)
from sentinux.script_generator import generate_remediation_script, list_generated_scripts


def _sample_report(target_file: Path) -> AuditReport:
    return AuditReport(
        report_id="rep-test01",
        os_info=OSInfo(
            distro_id="ubuntu",
            distro_name="Ubuntu 24.04",
            family=DistroFamily.UBUNTU,
            package_manager="apt",
            firewall_tool="ufw",
            mac_system="apparmor",
        ),
        security_score=70,
        risk_grade="C",
        risk_acknowledged=True,
        findings=[
            Finding(
                id="demo-file-fix",
                category="permissions",
                severity=Severity.MEDIUM,
                title="Fichier de test à durcir",
                summary="Valeur faible dans le fichier de test.",
                remediation=RemediationAction(
                    id="fix-demo",
                    title="Mettre à jour le fichier de test",
                    description="Remplace 'insecure' par 'hardened'.",
                    commands=[f"printf 'hardened\\n' > '{target_file}'"],
                    files_affected=[str(target_file)],
                    risk_level=RiskLevel.LOW,
                    requires_root=False,
                ),
            )
        ],
    )


def test_offline_ai_summary_fallback():
    report = _sample_report(Path("/tmp/unused"))
    summary = analyze_report_with_ai(report, AIConfig(provider=AIProviderType.NONE))
    assert summary.provider_used == "none"
    assert "Ubuntu 24.04" in summary.executive_summary


def test_ai_analyzer_parses_structured_json_response():
    report = _sample_report(Path("/tmp/unused"))
    fake_reply = (
        '```json\n'
        '{"executive_summary": "État correct mais améliorable.", '
        '"top_priorities": ["Corriger le fichier de test"], '
        '"network_assessment": "RAS", '
        '"finding_explanations": {"demo-file-fix": "Explication IA détaillée."}}\n'
        '```'
    )
    with patch("sentinux.ai.analyzer.AIClient.chat", return_value=fake_reply):
        summary = analyze_report_with_ai(
            report, AIConfig(provider=AIProviderType.OLLAMA, model="llama3.1:8b")
        )
    assert summary.executive_summary == "État correct mais améliorable."
    assert report.findings[0].ai_explanation == "Explication IA détaillée."


def test_ai_remediation_rejects_dangerous_llm_output():
    report = _sample_report(Path("/tmp/unused"))
    malicious_reply = '{"title":"Bad","description":"Bad","commands":["rm -rf /"],"files_affected":[]}'
    with patch("sentinux.ai.analyzer.AIClient.chat", return_value=malicious_reply):
        action, err = generate_ai_remediation(
            report.findings[0],
            report.os_info,
            AIConfig(provider=AIProviderType.OLLAMA, model="llama3.1:8b"),
        )
    assert action is None
    assert err is not None and "rejeté" in err


def test_script_generator_is_readonly_produces_valid_bash_dry_run_by_default(tmp_path):
    target_file = tmp_path / "sample.conf"
    target_file.write_text("insecure\n", encoding="utf-8")
    report = _sample_report(target_file)
    out_script = tmp_path / "fix.sh"

    record = generate_remediation_script(
        report,
        ["demo-file-fix"],
        ai_config=AIConfig(provider=AIProviderType.NONE),
        use_ai=False,
        output_path=out_script,
    )

    # 1. Sentinux NEVER modifies the target file itself!
    assert target_file.read_text(encoding="utf-8") == "insecure\n"
    assert out_script.exists()
    assert "#!/usr/bin/env bash" in record.script_content
    assert "backup_file" in record.script_content
    assert "DRY_RUN=1" in record.script_content
    assert "--apply" in record.script_content
    assert "--exec" in record.script_content
    assert "--dry-run" in record.script_content
    assert record.items[0].status == "ready"

    # 2. Generated script passes `bash -n` syntax validation
    syntax = subprocess.run(["bash", "-n", str(out_script)], capture_output=True, encoding="utf-8", errors="replace")
    assert syntax.returncode == 0, syntax.stderr

    # 3. Running generated script with NO arguments simulates by default (no root needed) and never alters target_file
    default_run = subprocess.run(["bash", str(out_script)], capture_output=True, encoding="utf-8", errors="replace")
    assert default_run.returncode == 0, default_run.stderr
    assert "[DRY-RUN]" in default_run.stdout
    assert "--apply" in default_run.stdout
    assert target_file.read_text(encoding="utf-8") == "insecure\n"

    # 4. Backwards-compatible explicit --dry-run and -n still simulate safely
    for flag in ("--dry-run", "-n"):
        dry = subprocess.run(["bash", str(out_script), flag], capture_output=True, encoding="utf-8", errors="replace")
        assert dry.returncode == 0, dry.stderr
        assert "[DRY-RUN]" in dry.stdout
        assert target_file.read_text(encoding="utf-8") == "insecure\n"

    # 5. --help, -h, and -? show usage including --apply and --exec and exit 0
    for help_flag in ("--help", "-h", "-?"):
        help_run = subprocess.run(
            ["bash", str(out_script), help_flag],
            capture_output=True,
            encoding="utf-8",
            errors="replace",
        )
        assert help_run.returncode == 0, help_run.stderr
        assert "--apply" in help_run.stdout
        assert "--exec" in help_run.stdout
        assert target_file.read_text(encoding="utf-8") == "insecure\n"

    # 6. Unknown / typo flags (e.g. -z, --dryrun) and conflicting flags MUST be rejected without altering target_file
    for bad_args in (["-z"], ["--dryrun"], ["--unknown"], ["--apply", "--dry-run"], ["--exec", "-n"]):
        bad = subprocess.run(["bash", str(out_script), *bad_args], capture_output=True, encoding="utf-8", errors="replace")
        assert bad.returncode == 2
        assert target_file.read_text(encoding="utf-8") == "insecure\n"

    # 7. --apply and its alias --exec switch out of dry-run and enforce root check (when non-root)
    if os.geteuid() != 0:
        for apply_flag in ("--apply", "--exec"):
            non_root = subprocess.run(
                ["bash", str(out_script), apply_flag],
                capture_output=True,
                encoding="utf-8",
                errors="replace",
            )
            assert non_root.returncode == 1
            assert "root" in non_root.stderr.lower()
            assert target_file.read_text(encoding="utf-8") == "insecure\n"

    # 8. Script is listed in generated scripts history
    saved = list_generated_scripts()
    assert any(s.script_id == record.script_id for s in saved)


def test_script_generator_uses_ai_and_blocks_dangerous_commands(tmp_path):
    report = _sample_report(tmp_path / "unused.conf")
    report.findings[0].remediation = None
    ai_reply = (
        '{"title":"Durcir permissions","description":"Applique chmod 600",'
        '"commands":["chmod 600 /etc/demo.conf"],"files_affected":["/etc/demo.conf"],'
        '"crash_warning":"Aucun risque majeur","rollback_hint":"chmod 644 /etc/demo.conf"}'
    )
    with patch("sentinux.ai.analyzer.AIClient.chat", return_value=ai_reply):
        rec = generate_remediation_script(
            report,
            ["demo-file-fix"],
            ai_config=AIConfig(provider=AIProviderType.OLLAMA, model="llama3.1:8b"),
            use_ai=True,
        )
    assert rec.items[0].source == "ai"
    assert rec.items[0].status == "ready"
    assert "chmod 600 /etc/demo.conf" in rec.script_content
    assert "backup_file" in rec.script_content


def test_script_generator_omits_backup_helper_when_no_files_affected(tmp_path):
    report = AuditReport(
        report_id="rep-pkg01",
        os_info=OSInfo(
            distro_id="ubuntu",
            distro_name="Ubuntu 24.04.5 LTS",
            version="24.04",
            family=DistroFamily.UBUNTU,
            package_manager="apt",
        ),
        risk_acknowledged=True,
        findings=[
            Finding(
                id="pkg-cve-matches",
                category="packages",
                severity=Severity.HIGH,
                title="1 vulnérabilité CVE corrigible détectée sur 1 paquet",
                summary="Correctifs publiés pour : curl",
                remediation=RemediationAction(
                    id="fix-vulnerable-packages",
                    title="Mettre à jour les paquets affectés par des CVE corrigibles",
                    description="Met à jour curl.",
                    commands=["apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install --only-upgrade -y curl"],
                    files_affected=[],
                    risk_level=RiskLevel.HIGH,
                    requires_root=True,
                ),
            )
        ],
    )
    out_script = tmp_path / "pkg_fix.sh"
    rec = generate_remediation_script(
        report,
        ["pkg-cve-matches"],
        ai_config=AIConfig(provider=AIProviderType.NONE),
        use_ai=False,
        output_path=out_script,
    )

    # Zero dead backup_file() code or misleading /var/backups directory path when files_affected is empty
    assert "backup_file" not in rec.script_content
    assert "BACKUP_DIR=" not in rec.script_content
    assert "Aucune sauvegarde /var/backups nécessaire" in rec.script_content
    assert "(avec sauvegardes)" not in rec.script_content

    syntax = subprocess.run(["bash", "-n", str(out_script)], capture_output=True, encoding="utf-8", errors="replace")
    assert syntax.returncode == 0, syntax.stderr

    # Default dry-run works without root and -? / -z behave strictly as expected
    dry = subprocess.run(["bash", str(out_script)], capture_output=True, encoding="utf-8", errors="replace")
    assert dry.returncode == 0, dry.stderr
    assert "[DRY-RUN]" in dry.stdout

    help_q = subprocess.run(["bash", str(out_script), "-?"], capture_output=True, encoding="utf-8", errors="replace")
    assert help_q.returncode == 0, help_q.stderr
    assert "--apply" in help_q.stdout

    bad_z = subprocess.run(["bash", str(out_script), "-z"], capture_output=True, encoding="utf-8", errors="replace")
    assert bad_z.returncode == 2


def test_list_available_models_openai_gemini_anthropic():
    models, msg = list_available_models(AIConfig(provider=AIProviderType.OPENAI, api_key=""))
    assert models == []
    assert any(tok in msg.lower() for tok in ("api key", "clé api", "clave api", "api-schlüssel"))

    # OpenAI: sorted latest released first by `created` timestamp (and non-chat hidden)
    fake_openai_resp = MagicMock(status_code=200)
    fake_openai_resp.json.return_value = {
        "data": [
            {"id": "text-embedding-3-small", "created": 1706000000},
            {"id": "whisper-1", "created": 1677532384},
            {"id": "gpt-4o-mini", "created": 1721172741},
            {"id": "gpt-4.1", "created": 1744600000},
            {"id": "gpt-5.2", "created": 1765000000},
            {"id": "o3-mini", "created": 1738281600},
        ]
    }
    with patch("httpx.Client.get", return_value=fake_openai_resp):
        models, _ = list_available_models(AIConfig(provider=AIProviderType.OPENAI, api_key="test-key"))
    assert models[0] == "gpt-5.2"
    assert models.index("gpt-5.2") < models.index("gpt-4.1") < models.index("gpt-4o-mini")
    assert "o3-mini" in models
    assert "whisper-1" not in models
    assert "text-embedding-3-small" not in models

    # Gemini: dynamically ranks newest major/minor version first (3.0 > 2.5 > 2.0)
    fake_gemini_resp = MagicMock(status_code=200)
    fake_gemini_resp.json.return_value = {
        "models": [
            {"name": "models/embedding-001", "supportedGenerationMethods": ["embedContent"]},
            {"name": "models/gemini-2.0-flash", "supportedGenerationMethods": ["generateContent"]},
            {"name": "models/gemini-2.5-flash", "supportedGenerationMethods": ["generateContent"]},
            {"name": "models/gemini-2.5-pro", "supportedGenerationMethods": ["generateContent"]},
            {"name": "models/gemini-3.0-pro", "supportedGenerationMethods": ["generateContent"]},
        ]
    }
    with patch("httpx.Client.get", return_value=fake_gemini_resp):
        models, _ = list_available_models(AIConfig(provider=AIProviderType.GEMINI, api_key="test-key"))
    assert models[0] == "gemini-3.0-pro"
    assert models == ["gemini-3.0-pro", "gemini-2.5-pro", "gemini-2.5-flash", "gemini-2.0-flash"]

    # Anthropic: newest created_at first
    fake_anth_resp = MagicMock(status_code=200)
    fake_anth_resp.json.return_value = {
        "data": [
            {"id": "claude-3-5-sonnet-20241022", "created_at": "2024-10-22T00:00:00Z"},
            {"id": "claude-sonnet-4-6-20260514", "created_at": "2026-05-14T00:00:00Z"},
            {"id": "claude-sonnet-4-5-20250929", "created_at": "2025-09-29T00:00:00Z"},
        ]
    }
    with patch("httpx.Client.get", return_value=fake_anth_resp):
        models, _ = list_available_models(AIConfig(provider=AIProviderType.ANTHROPIC, api_key="test-key"))
    assert models[0] == "claude-sonnet-4-6-20260514"

    # Ollama: newest modified_at first
    fake_ollama_resp = MagicMock(status_code=200)
    fake_ollama_resp.json.return_value = {
        "models": [
            {"name": "llama3.1:8b", "modified_at": "2025-02-01T10:00:00Z"},
            {"name": "qwen3:14b", "modified_at": "2026-11-15T12:30:00Z"},
        ]
    }
    with patch("httpx.Client.get", return_value=fake_ollama_resp):
        models, _ = list_available_models(AIConfig(provider=AIProviderType.OLLAMA))
    assert models == ["qwen3:14b", "llama3.1:8b"]

    fake_401 = MagicMock(status_code=401)
    with patch("httpx.Client.get", return_value=fake_401):
        models, msg = list_available_models(AIConfig(provider=AIProviderType.ANTHROPIC, api_key="bad-key"))
    assert models == []
    assert "401" in msg


def test_model_preference_persistence_and_auto_latest_fallback():
    # Initially no pinned model -> resolve_default_or_latest_model picks latest released from API
    cfg = AIConfig(provider=AIProviderType.GEMINI, api_key="test-key")
    with patch(
        "sentinux.ai.provider.list_available_models",
        return_value=(["gemini-3.0-pro", "gemini-2.5-flash"], "2 models"),
    ):
        resolved = resolve_default_or_latest_model(cfg)
    assert resolved == "gemini-3.0-pro"

    # Once user picks a model, it becomes the persisted default for next launch
    save_ai_model_pref(AIProviderType.GEMINI, "gemini-2.5-flash")
    assert get_saved_ai_provider() == AIProviderType.GEMINI
    assert get_saved_ai_model(AIProviderType.GEMINI) == "gemini-2.5-flash"

    reloaded = load_default_ai_config()
    assert reloaded.provider == AIProviderType.GEMINI
    assert reloaded.model == "gemini-2.5-flash"

    # Saved model takes precedence over auto-latest until reset
    with patch(
        "sentinux.ai.provider.list_available_models",
        return_value=(["gemini-3.0-pro", "gemini-2.5-flash"], "2 models"),
    ):
        assert resolve_default_or_latest_model(cfg) == "gemini-2.5-flash"

    # Resetting reverts to auto-selecting the latest released model
    clear_saved_ai_model_pref(AIProviderType.GEMINI)
    assert get_saved_ai_model(AIProviderType.GEMINI) is None
    with patch(
        "sentinux.ai.provider.list_available_models",
        return_value=(["gemini-3.0-pro", "gemini-2.5-flash"], "2 models"),
    ):
        assert resolve_default_or_latest_model(cfg) == "gemini-3.0-pro"


def test_ai_report_digest_includes_explicit_security_controls():
    report = _sample_report(Path("/tmp/unused"))
    report.network = NetworkAuditResult(
        listening_sockets=[
            ListeningSocket(
                protocol="tcp",
                local_address="::ffff:127.0.0.1",
                local_port=33515,
                exposed_externally=False,
                process_name="sidecar-web-ser",
            )
        ]
    )

    digest = json.loads(_build_report_digest(report, strict_cloud=True))
    ctrl = digest["security_controls"]
    assert ctrl["firewall_tool"] == "ufw"
    assert ctrl["firewall_status"] == "active"
    assert ctrl["mac_status"] == "active"
    assert ctrl["ssh_server_listening"] is False
    assert digest["network"]["exposed_sockets"] == []

    # Verify privacy scrubber keeps security_controls readable for cloud AI
    scrubbed = preview_ai_payload(report, AIConfig(provider=AIProviderType.OPENAI, strict_cloud_mode=True))
    assert not scrubbed.blocked
    assert '"firewall_status": "active"' in scrubbed.scrubbed_text

    # When firewall-inactive is present, firewall_status switches to inactive
    report.findings.append(
        Finding(
            id="firewall-inactive",
            category="firewall",
            severity=Severity.HIGH,
            title="Pare-feu inactif",
            summary="UFW inactif.",
        )
    )
    digest_inactive = json.loads(_build_report_digest(report))
    assert digest_inactive["security_controls"]["firewall_status"] == "inactive"

    # Remote SSH audits always mark ssh_server_listening=True
    report.target_mode = TargetMode.SSH
    digest_ssh = json.loads(_build_report_digest(report))
    assert digest_ssh["security_controls"]["ssh_server_listening"] is True

    # When hardening was skipped, firewall_status is explicitly not_checked
    report.metadata["hardening_checked"] = False
    digest_unchecked = json.loads(_build_report_digest(report))
    assert digest_unchecked["security_controls"]["firewall_status"] == "not_checked"
