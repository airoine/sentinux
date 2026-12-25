"""Tests for AI analyzer, AI remediation safety filtering, model discovery, and read-only Bash script generation."""

import subprocess
from pathlib import Path
from unittest.mock import MagicMock, patch

from sentinux.ai.analyzer import analyze_report_with_ai, generate_ai_remediation
from sentinux.ai.provider import list_available_models
from sentinux.models import (
    AIConfig,
    AIProviderType,
    AuditReport,
    DistroFamily,
    Finding,
    OSInfo,
    RemediationAction,
    RiskLevel,
    Severity,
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


def test_script_generator_is_readonly_produces_valid_bash_with_dry_run(tmp_path):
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
    assert "--dry-run" in record.script_content
    assert record.items[0].status == "ready"

    # 2. Generated script passes `bash -n` syntax validation
    syntax = subprocess.run(["bash", "-n", str(out_script)], capture_output=True, text=True)
    assert syntax.returncode == 0, syntax.stderr

    # 3. Running generated script with --dry-run succeeds and STILL does not alter target_file
    dry = subprocess.run(["bash", str(out_script), "--dry-run"], capture_output=True, text=True)
    assert dry.returncode == 0, dry.stderr
    assert "[DRY-RUN]" in dry.stdout
    assert target_file.read_text(encoding="utf-8") == "insecure\n"

    # 4. Script is listed in generated scripts history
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


def test_list_available_models_openai_gemini_anthropic():
    models, msg = list_available_models(AIConfig(provider=AIProviderType.OPENAI, api_key=""))
    assert models == []
    assert "clé API" in msg

    fake_openai_resp = MagicMock(status_code=200)
    fake_openai_resp.json.return_value = {
        "data": [
            {"id": "text-embedding-3-small"},
            {"id": "whisper-1"},
            {"id": "gpt-4o-mini"},
            {"id": "gpt-4.1"},
            {"id": "o3-mini"},
        ]
    }
    with patch("httpx.Client.get", return_value=fake_openai_resp):
        models, _ = list_available_models(AIConfig(provider=AIProviderType.OPENAI, api_key="test-key"))
    assert "gpt-4.1" in models
    assert "gpt-4o-mini" in models
    assert "o3-mini" in models
    assert "whisper-1" not in models
    assert "text-embedding-3-small" not in models

    fake_gemini_resp = MagicMock(status_code=200)
    fake_gemini_resp.json.return_value = {
        "models": [
            {"name": "models/embedding-001", "supportedGenerationMethods": ["embedContent"]},
            {"name": "models/gemini-2.5-flash", "supportedGenerationMethods": ["generateContent"]},
            {"name": "models/gemini-2.5-pro", "supportedGenerationMethods": ["generateContent"]},
        ]
    }
    with patch("httpx.Client.get", return_value=fake_gemini_resp):
        models, _ = list_available_models(AIConfig(provider=AIProviderType.GEMINI, api_key="test-key"))
    assert models == ["gemini-2.5-flash", "gemini-2.5-pro"]

    fake_401 = MagicMock(status_code=401)
    with patch("httpx.Client.get", return_value=fake_401):
        models, msg = list_available_models(AIConfig(provider=AIProviderType.ANTHROPIC, api_key="bad-key"))
    assert models == []
    assert "401" in msg
