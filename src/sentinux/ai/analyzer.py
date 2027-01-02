"""AI security report analyzer and safe AI remediation generator."""

from __future__ import annotations

import json
import re
from typing import Any

from sentinux.ai.provider import AIClient
from sentinux.ai.scrubber import (
    AIPrivacyBlockError,
    ScrubReport,
    scrub_with_report,
    verify_safe_for_ai,
)
from sentinux.i18n import AI_LANGUAGE_NAMES, get_active_language, normalize_lang_code, t
from sentinux.models import (
    AIConfig,
    AIProviderType,
    AISummary,
    AuditReport,
    Finding,
    OSInfo,
    RemediationAction,
    TargetMode,
)
from sentinux.safety import validate_command_list
from sentinux.secrets_vault import get_all_stored_secrets_for_redaction

AUDIT_SYSTEM_PROMPT = """Tu es Sentinux AI, un expert senior en cybersécurité Linux (Ubuntu, Debian, Fedora).
Tu reçois le rapport structuré d'un audit système et réseau.
Réponds STRICTEMENT en JSON valide (sans texte hors JSON) avec les clés suivantes :
{
  "executive_summary": "Résumé clair et pédagogique de l'état de sécurité global de la machine (3 à 5 phrases).",
  "top_priorities": ["Priorité 1 concrète", "Priorité 2 concrète", "Priorité 3 concrète"],
  "network_assessment": "Analyse claire du trafic entrant/sortant, des ports exposés et d'éventuelles fuites de données sensibles.",
  "finding_explanations": {
    "<finding_id>": "Explication claire du risque réel et de comment corriger proprement."
  }
}
Règles :
- Sois précis, concret et honnête (ne pas inventer de failles absentes du rapport).
- Adapte toujours tes conseils à la distribution Linux détectée.
- Tiens compte du bloc `security_controls` : si `firewall_status` vaut `"active"`, le pare-feu est DÉJÀ actif et fonctionnel (ne recommande PAS de l'activer). Si `mac_status` vaut `"active"`, AppArmor/SELinux est déjà actif. Si `ssh_server_listening` vaut `false`, ne donne pas d'avertissement de coupure SSH inutile.
- Les observations marquées `is_known: true` (sévérité `known`) ont été volontairement validées par l'utilisateur comme connues et non critiques : ne les classe pas en priorités urgentes, mentionne-les seulement si pertinent.
- Mentionne clairement quand un correctif présente un risque de coupure SSH ou d'instabilité système.
"""

FIX_SYSTEM_PROMPT = """Tu es Sentinux AI, expert en durcissement Linux (Ubuntu, Debian, Fedora).
L'utilisateur te demande de proposer un correctif concret et SÛR pour un problème de sécurité précis.
Réponds STRICTEMENT en JSON valide (sans markdown ni texte autour) :
{
  "title": "Titre court du correctif",
  "description": "Explication claire de ce que font les commandes",
  "commands": ["commande shell 1", "commande shell 2"],
  "files_affected": ["/chemin/fichier/modifie"],
  "crash_warning": "Avertissement honnête sur les risques possibles (coupure SSH, service arrêté, etc.)",
  "rollback_hint": "Comment annuler proprement le changement"
}
Règles de sécurité absolues :
- Jamais de commandes destructrices (rm -rf /, mkfs, dd, curl|bash, shutdown).
- Utilise uniquement des commandes natives à la distribution indiquée.
- Si le problème nécessite une investigation manuelle (ex. fuite de données, malware, compte UID 0 suspect), propose uniquement des commandes de diagnostic ou de confinement prudent (et explique pourquoi).
"""


def _extract_json_object(raw: str) -> dict[str, Any]:
    """Extract a JSON object from an LLM response even if wrapped in code fences."""
    cleaned = raw.strip()
    fence_match = re.search(r"```(?:json)?\s*(\{[\s\S]*?\})\s*```", cleaned)
    if fence_match:
        cleaned = fence_match.group(1)
    else:
        start = cleaned.find("{")
        end = cleaned.rfind("}")
        if start != -1 and end != -1 and end > start:
            cleaned = cleaned[start : end + 1]
    return json.loads(cleaned)


def _build_offline_summary(report: AuditReport, lang: str | None = None) -> AISummary:
    """Deterministic fallback summary localized in EN/FR/ES/DE when no AI provider is configured."""
    code = normalize_lang_code(lang) or get_active_language()
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0, "known": 0}
    for f in report.findings:
        counts[f.severity.value] = counts.get(f.severity.value, 0) + 1

    known_part = t("offline_known_part", lang=code, known=counts["known"]) if counts["known"] else ""
    exec_sum = t(
        "offline_exec_sum",
        lang=code,
        distro=report.os_info.distro_name,
        score=report.security_score,
        grade=report.risk_grade,
        crit=counts["critical"],
        high=counts["high"],
        med=counts["medium"],
        low=counts["low"],
        known_part=known_part,
    )
    active_findings = [f for f in report.findings if not f.is_known]
    top = [f"[{f.severity.value.upper()}] {f.title}" for f in active_findings[:5]]
    if not top:
        top = [t("offline_no_issues", lang=code)]

    if report.network:
        exposed = sum(1 for s in report.network.listening_sockets if s.exposed_externally)
        out_pub = sum(
            1 for c in report.network.connections if c.direction == "outbound" and not c.is_private_ip
        )
        net_msg = t(
            "offline_net_sum",
            lang=code,
            ports=len(report.network.listening_sockets),
            exposed=exposed,
            out_pub=out_pub,
            leaks=len(report.network.leak_alerts),
        )
    else:
        net_msg = t("offline_net_none", lang=code)

    return AISummary(
        provider_used="none",
        model_used="deterministic",
        scrubbed=False,
        executive_summary=exec_sum,
        top_priorities=top,
        network_assessment=net_msg,
    )


def _infer_security_controls(report: AuditReport) -> dict[str, Any]:
    """Derive explicit security control states so the AI never recommends enabling active controls."""
    finding_ids = {f.id for f in report.findings}
    hardening_checked = report.metadata.get("hardening_checked", True) is not False

    if not hardening_checked:
        firewall_status = "not_checked"
        mac_status = "not_checked"
    else:
        if "firewall-inactive" in finding_ids:
            firewall_status = "inactive"
        elif "firewall-unverified-no-root" in finding_ids:
            firewall_status = "unverified_without_sudo"
        elif "firewall-ipv6-unfiltered" in finding_ids:
            firewall_status = "active_ipv4_only_ipv6_unfiltered"
        elif report.os_info.firewall_tool in ("none", "unknown", ""):
            firewall_status = "none"
        else:
            firewall_status = "active"

        if "mac-selinux-not-enforcing" in finding_ids or "mac-apparmor-disabled" in finding_ids:
            mac_status = "inactive"
        elif report.os_info.mac_system in ("none", "unknown", ""):
            mac_status = "none"
        else:
            mac_status = "active"

    ssh_listening: bool | None
    if report.target_mode == TargetMode.SSH or any(fid.startswith("ssh-") for fid in finding_ids):
        ssh_listening = True
    elif report.network is not None:
        ssh_listening = any(
            s.protocol.startswith("tcp")
            and (s.local_port == 22 or (s.process_name or "").lower() == "sshd")
            for s in report.network.listening_sockets
        )
    else:
        ssh_listening = None

    return {
        "firewall_tool": report.os_info.firewall_tool,
        "firewall_status": firewall_status,
        "mac_system": report.os_info.mac_system,
        "mac_status": mac_status,
        "ssh_server_listening": ssh_listening,
    }


def _build_report_digest(report: AuditReport, *, strict_cloud: bool = False) -> str:
    """Create a compact JSON digest of the audit report suitable for an LLM context window.

    In strict_cloud mode, raw file/command evidence excerpts and local DNS query domains are omitted
    or minimized to prevent accidental disclosure of sensitive system details to cloud APIs.
    """
    payload: dict[str, Any] = {
        "os": {
            "distro_name": report.os_info.distro_name,
            "family": report.os_info.family.value,
            "kernel": report.os_info.kernel,
            "arch": report.os_info.arch,
            "package_manager": report.os_info.package_manager,
            "firewall_tool": report.os_info.firewall_tool,
            "mac_system": report.os_info.mac_system,
        },
        "security_controls": _infer_security_controls(report),
        "security_score": report.security_score,
        "risk_grade": report.risk_grade,
        "findings": [
            {
                "id": f.id,
                "category": f.category,
                "severity": f.severity.value,
                "is_known": f.is_known,
                "original_severity": f.original_severity.value if f.original_severity else None,
                "known_reason": f.known_reason,
                "title": f.title,
                "summary": f.summary,
                "evidence": "" if strict_cloud else f.evidence[:350],
                "cve_ids": f.cve_ids[:10],
            }
            for f in report.findings[:35]
        ],
        "vulnerabilities_count": len(report.vulnerabilities),
        "vulnerabilities_fixable_count": sum(1 for v in report.vulnerabilities if v.fix_available is True),
        "vulnerabilities_unfixed_count": sum(1 for v in report.vulnerabilities if v.fix_available is not True),
        "vulnerabilities_sample": [v.model_dump() for v in report.vulnerabilities[:15]],
    }
    if report.network:
        payload["network"] = {
            "capture_mode": report.network.capture_mode,
            "dns_servers_count": len(report.network.dns_servers),
            "dns_servers": [] if strict_cloud else report.network.dns_servers,
            "dns_queries_sample": [] if strict_cloud else report.network.dns_queries_observed[:20],
            "exposed_sockets": [
                {
                    "protocol": s.protocol,
                    "local_port": s.local_port,
                    "exposed_externally": s.exposed_externally,
                    "process_name": s.process_name,
                }
                for s in report.network.listening_sockets
                if s.exposed_externally
            ][:20],
            "external_connections": [
                {
                    "direction": c.direction,
                    "protocol": c.protocol,
                    "remote_address": c.remote_address,
                    "remote_port": c.remote_port,
                    "process_name": c.process_name,
                    "is_encrypted_protocol": c.is_encrypted_protocol,
                    "suspicious_reason": c.suspicious_reason,
                }
                for c in report.network.connections
                if not c.is_private_ip
            ][:25],
            "leak_alerts": [
                {
                    "protocol": a.protocol,
                    "leak_type": a.leak_type,
                    "severity": a.severity.value,
                    "description": a.description,
                }
                for a in report.network.leak_alerts[:15]
            ],
        }
    return json.dumps(payload, ensure_ascii=False, indent=2)


def preview_ai_payload(report: AuditReport, ai_config: AIConfig) -> ScrubReport:
    """Build and sanitize the exact payload that Sentinux would send to the configured AI."""
    use_strict = ai_config.strict_cloud_mode and not ai_config.is_local
    raw_digest = _build_report_digest(report, strict_cloud=use_strict)
    should_scrub = ai_config.privacy_scrub or not ai_config.is_local
    vault_secrets = get_all_stored_secrets_for_redaction()
    if ai_config.api_key and ai_config.api_key not in vault_secrets:
        vault_secrets.append(ai_config.api_key)
    if should_scrub:
        return scrub_with_report(
            raw_digest,
            hostname=report.os_info.hostname,
            mask_ips=not ai_config.is_local or ai_config.privacy_scrub,
            mask_high_entropy=True,
            extra_secrets=vault_secrets,
        )
    safe, reason = verify_safe_for_ai(raw_digest, extra_secrets=vault_secrets)
    return ScrubReport(scrubbed_text=raw_digest, blocked=not safe, block_reason=reason)


def analyze_report_with_ai(report: AuditReport, ai_config: AIConfig) -> AISummary:
    """Enrich an AuditReport with AI explanations, priorities, and network assessment."""
    lang_code = normalize_lang_code(ai_config.language) or get_active_language()
    if ai_config.provider == AIProviderType.NONE:
        return _build_offline_summary(report, lang=lang_code)

    use_strict = ai_config.strict_cloud_mode and not ai_config.is_local
    scrub_rep = preview_ai_payload(report, ai_config)
    should_scrub = ai_config.privacy_scrub or not ai_config.is_local

    if scrub_rep.blocked and not ai_config.is_local:
        fallback = _build_offline_summary(report, lang=lang_code)
        fallback.provider_used = ai_config.provider.value
        fallback.model_used = ai_config.model or "default"
        fallback.scrubbed = True
        fallback.strict_cloud_mode = use_strict
        fallback.redactions_count = scrub_rep.total_redactions
        fallback.redactions_by_category = scrub_rep.redactions_by_category
        fallback.raw_error = scrub_rep.block_reason or "Blocked by AI privacy guard."
        return fallback

    lang_hint = AI_LANGUAGE_NAMES.get(lang_code, "English")
    user_prompt = (
        f"Output language required: {lang_hint} (write every human-readable JSON value in {lang_hint}).\n"
        f"Anonymized Linux security audit report to analyze:\n\n{scrub_rep.scrubbed_text}"
    )

    client = AIClient(ai_config)
    try:
        raw = client.chat(AUDIT_SYSTEM_PROMPT, user_prompt)
        parsed = _extract_json_object(raw)
        explanations = parsed.get("finding_explanations", {})
        if isinstance(explanations, dict):
            for finding in report.findings:
                if finding.id in explanations and isinstance(explanations[finding.id], str):
                    finding.ai_explanation = explanations[finding.id]

        return AISummary(
            provider_used=ai_config.provider.value,
            model_used=ai_config.model or "default",
            scrubbed=should_scrub,
            strict_cloud_mode=use_strict,
            redactions_count=scrub_rep.total_redactions,
            redactions_by_category=scrub_rep.redactions_by_category,
            sent_payload_preview=scrub_rep.scrubbed_text[:6000],
            executive_summary=str(parsed.get("executive_summary", "")).strip(),
            top_priorities=[str(x) for x in parsed.get("top_priorities", [])][:6],
            network_assessment=str(parsed.get("network_assessment", "")).strip(),
        )
    except Exception as exc:
        fallback = _build_offline_summary(report, lang=lang_code)
        fallback.provider_used = ai_config.provider.value
        fallback.model_used = ai_config.model or "default"
        fallback.scrubbed = should_scrub
        fallback.strict_cloud_mode = use_strict
        fallback.redactions_count = scrub_rep.total_redactions
        fallback.redactions_by_category = scrub_rep.redactions_by_category
        fallback.sent_payload_preview = scrub_rep.scrubbed_text[:6000]
        fallback.raw_error = str(exc)
        return fallback


def generate_ai_remediation(
    finding: Finding,
    os_info: OSInfo,
    ai_config: AIConfig,
) -> tuple[RemediationAction | None, str | None]:
    """Ask the configured AI to generate a tailored, safety-validated remediation action."""
    if ai_config.provider == AIProviderType.NONE:
        return finding.remediation, "Aucun fournisseur IA configuré ; utilisation du correctif intégré."

    use_strict = ai_config.strict_cloud_mode and not ai_config.is_local
    context = {
        "os": {
            "distro": os_info.distro_name,
            "family": os_info.family.value,
            "package_manager": os_info.package_manager,
            "firewall": os_info.firewall_tool,
            "mac": os_info.mac_system,
        },
        "finding": {
            "id": finding.id,
            "category": finding.category,
            "severity": finding.severity.value,
            "title": finding.title,
            "summary": finding.summary,
            "evidence": "" if use_strict else finding.evidence[:400],
            "recommendation": finding.recommendation,
        },
    }
    text = json.dumps(context, ensure_ascii=False, indent=2)
    if ai_config.privacy_scrub or not ai_config.is_local:
        vault_secrets = get_all_stored_secrets_for_redaction()
        if ai_config.api_key and ai_config.api_key not in vault_secrets:
            vault_secrets.append(ai_config.api_key)
        scrub_rep = scrub_with_report(
            text, hostname=os_info.hostname, mask_ips=True, extra_secrets=vault_secrets
        )
        if scrub_rep.blocked and not ai_config.is_local:
            raise AIPrivacyBlockError(scrub_rep.block_reason or "Secret détecté dans la requête IA.")
        text = scrub_rep.scrubbed_text

    client = AIClient(ai_config)
    lang_code = normalize_lang_code(ai_config.language) or get_active_language()
    lang_hint = AI_LANGUAGE_NAMES.get(lang_code, "English")
    try:
        raw = client.chat(
            FIX_SYSTEM_PROMPT,
            f"Output language required: {lang_hint}.\nPropose a safe remediation for:\n\n{text}",
        )
        parsed = _extract_json_object(raw)
        commands = [str(c).strip() for c in parsed.get("commands", []) if str(c).strip()]
        verdict = validate_command_list(commands)
        if not verdict.allowed:
            return None, f"Correctif IA rejeté par le garde-fou de sécurité : {'; '.join(verdict.reasons)}"

        action = RemediationAction(
            id=f"ai-fix-{finding.id}",
            title=str(parsed.get("title") or f"Correctif IA : {finding.title}"),
            description=str(parsed.get("description") or ""),
            commands=commands,
            files_affected=[str(p) for p in parsed.get("files_affected", []) if str(p).strip()],
            risk_level=verdict.risk_level,
            requires_root=True,
            crash_warning=str(
                parsed.get("crash_warning")
                or "Correctif généré par IA : vérifiez chaque commande avant d'appliquer (risque d'instabilité)."
            ),
            rollback_hint=str(parsed.get("rollback_hint") or ""),
            dead_man_switch=verdict.needs_dead_man_switch,
            source="ai",
        )
        finding.ai_remediation = action
        return action, None
    except Exception as exc:
        return None, f"Impossible de générer un correctif IA : {exc}"
