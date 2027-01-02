"""High-level audit orchestration, scoring, and report persistence."""

from __future__ import annotations

import time
from collections.abc import Callable
from pathlib import Path

from sentinux.ai.analyzer import analyze_report_with_ai
from sentinux.collectors.containers import collect_container_and_sandbox_findings
from sentinux.collectors.hardening import run_hardening_collectors
from sentinux.collectors.hardware import collect_hardware_info
from sentinux.collectors.hygiene import collect_hygiene_and_persistence_findings
from sentinux.collectors.network import collect_network_audit
from sentinux.collectors.os_detect import detect_os
from sentinux.collectors.packages import collect_package_audit
from sentinux.config import get_reports_dir
from sentinux.diff_engine import compute_audit_diff
from sentinux.executors import create_executor
from sentinux.executors.base import CommandExecutor, RecordingExecutor, verify_sudo_access
from sentinux.known_findings import (
    apply_known_findings,
    mark_finding_known,
    reset_known_finding,
)
from sentinux.models import (
    AIConfig,
    AuditOptions,
    AuditReport,
    Finding,
    KnownFindingRule,
    Severity,
    TargetConfig,
)
from sentinux.safety import AUDIT_RISK_WARNING_FR

SEVERITY_PENALTY: dict[Severity, int] = {
    Severity.CRITICAL: 25,
    Severity.HIGH: 12,
    Severity.MEDIUM: 6,
    Severity.LOW: 2,
    Severity.INFO: 0,
    Severity.KNOWN: 0,
}

SEVERITY_ORDER: dict[Severity, int] = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
    Severity.KNOWN: 5,
}


def compute_security_score(findings: list[Finding]) -> tuple[int, str]:
    """Compute a 0-100 posture score and letter grade A-F."""
    penalty = sum(SEVERITY_PENALTY.get(f.severity, 0) for f in findings)
    score = max(0, min(100, 100 - penalty))
    if score >= 90:
        grade = "A"
    elif score >= 75:
        grade = "B"
    elif score >= 60:
        grade = "C"
    elif score >= 40:
        grade = "D"
    else:
        grade = "F"
    return score, grade


def save_report(report: AuditReport, path: Path | None = None) -> Path:
    """Persist an AuditReport as JSON."""
    target_path = path or (get_reports_dir() / f"audit-{report.report_id}.json")
    target_path.parent.mkdir(parents=True, exist_ok=True)
    target_path.write_text(report.model_dump_json(indent=2), encoding="utf-8")
    return target_path


def load_report(report_id_or_path: str) -> AuditReport:
    """Load a saved AuditReport by file path, report_id, or 'latest'."""
    if report_id_or_path == "latest":
        saved = list_saved_reports()
        if not saved:
            raise FileNotFoundError("Aucun rapport sauvegardé trouvé.")
        return saved[0]
    candidate = Path(report_id_or_path)
    if candidate.exists():
        return AuditReport.model_validate_json(candidate.read_text(encoding="utf-8"))
    by_id = get_reports_dir() / f"audit-{report_id_or_path}.json"
    if by_id.exists():
        return AuditReport.model_validate_json(by_id.read_text(encoding="utf-8"))
    raise FileNotFoundError(f"Rapport introuvable : {report_id_or_path}")


def list_saved_reports() -> list[AuditReport]:
    """Return saved reports ordered from newest to oldest."""
    reports: list[AuditReport] = []
    for path in sorted(get_reports_dir().glob("audit-*.json"), key=lambda p: p.stat().st_mtime, reverse=True):
        try:
            reports.append(AuditReport.model_validate_json(path.read_text(encoding="utf-8")))
        except Exception:
            continue
    return reports


def find_previous_report(target_label: str, *, exclude_report_id: str = "") -> AuditReport | None:
    """Return the most recent saved report for the same target_label (excluding exclude_report_id)."""
    for rep in list_saved_reports():
        if rep.target_label == target_label and rep.report_id != exclude_report_id:
            return rep
    return None


def export_report_markdown(report: AuditReport) -> str:
    """Render an AuditReport as a clean Markdown security report."""
    mode_label = "Approfondi (Deep Scan)" if report.deep_scan else "Standard"
    dur_label = f"{report.scan_duration_seconds:.1f}s" if report.scan_duration_seconds else "n/a"
    pkg_tot = report.metadata.get("packages_total")
    pkg_chk = report.metadata.get("packages_osv_checked")
    pkg_cov = f" | **Paquets OSV.dev vérifiés** : {pkg_chk}/{pkg_tot}" if pkg_tot is not None and pkg_chk is not None else ""
    lines = [
        f"# Rapport d'audit de sécurité Sentinux — `{report.target_label}`",
        "",
        f"- **Date** : {report.created_at}",
        f"- **Mode d'analyse** : **{mode_label}** (durée : `{dur_label}` · {len(report.command_log)} sonde(s)/commande(s) exécutée(s)){pkg_cov}",
        f"- **Système** : {report.os_info.distro_name} (noyau `{report.os_info.kernel}`, `{report.os_info.arch}`)",
        f"- **Score de sécurité** : **{report.security_score}/100** (Note **{report.risk_grade}**) — *Échelle : A (90–100), B (75–89), C (60–74), D (40–59), F (<40) ; pénalités : CRIT -25, HIGH -12, MED -6, LOW -2, CONNU 0*",
        f"- **Gestionnaire paquets / Pare-feu / MAC** : `{report.os_info.package_manager}` / `{report.os_info.firewall_tool}` / `{report.os_info.mac_system}`",
        "",
    ]

    if report.hardware:
        hw = report.hardware
        primary_hw = hw.product_version or hw.model_name
        if hw.vendor and primary_hw and primary_hw.lower().startswith(hw.vendor.lower()):
            machine_lbl = primary_hw
        else:
            machine_lbl = " ".join(x for x in (hw.vendor, primary_hw) if x) or hw.hostname
        is_arm_fw = any(k in (hw.boot_mode or "").lower() for k in ("arm", "eeprom", "device tree"))
        fw_heading = "Firmware / Boot" if is_arm_fw else "BIOS / UEFI"
        cpu_speed = f"{hw.cpu_max_mhz / 1000:.2f} GHz max" if hw.cpu_max_mhz else (
            f"{hw.cpu_cur_mhz / 1000:.2f} GHz" if hw.cpu_cur_mhz else "n/a"
        )
        ram_spec = f" ({hw.ram_type} {hw.ram_speed})".strip() if (hw.ram_type or hw.ram_speed) else ""
        disk_summary = ", ".join(f"{d.disk_type} {d.size_gb} Go ({d.model})" for d in hw.disks) or "non détecté"
        lines.extend(
            [
                "## Caractéristiques matérielles & BIOS",
                f"- **Machine** : {machine_lbl} ({hw.chassis_type or 'Linux'})",
                f"- **{fw_heading}** : `{hw.bios_vendor or hw.boot_mode}` version `{hw.bios_version or '?'}` (date : `{hw.bios_date or '?'}`) — {hw.boot_mode} | Secure Boot : {hw.secure_boot} | TPM : {hw.tpm_version}",
                f"- **Processeur** : {hw.cpu_model or '?'} ({hw.cpu_cores} cœurs / {hw.cpu_threads} threads, {cpu_speed})",
                f"- **Mémoire RAM** : {hw.ram_total_gb} Go{ram_spec} (utilisée : {hw.ram_used_gb} Go / {hw.ram_percent}%)",
                f"- **Disques** : {disk_summary}",
                f"- **GPU** : {', '.join(hw.gpus) or 'non détecté'}",
                "",
            ]
        )

    if report.diff:
        d = report.diff
        lines.extend(
            [
                "## Évolution par rapport à l'audit précédent (Diff)",
                f"- **Rapport précédent** : `{d.previous_report_id}` ({d.previous_score}/100, Note {d.previous_grade})",
                f"- **Évolution du score** : `{d.score_delta:+d}` point(s)",
                f"- **Nouvelles failles** : {len(d.new_findings)} | **Failles résolues** : {len(d.resolved_findings)}",
                f"- **Nouveaux ports exposés** : {len(d.new_exposed_ports)} | **Nouvelles CVE** : {len(d.new_cves)}",
                "",
            ]
        )

    if report.ai_summary:
        lines.extend(
            [
                "## Synthèse IA",
                f"*Fournisseur : `{report.ai_summary.provider_used}` (`{report.ai_summary.model_used}`) — Données anonymisées : {'Oui' if report.ai_summary.scrubbed else 'Non'}*",
                "",
                report.ai_summary.executive_summary,
                "",
                "### Priorités principales",
            ]
        )
        for prio in report.ai_summary.top_priorities:
            lines.append(f"- {prio}")
        lines.extend(["", "### Analyse réseau", report.ai_summary.network_assessment, ""])

    lines.append(f"## Problèmes détectés ({len(report.findings)})")
    lines.append("")
    if not report.findings:
        lines.append("Aucun problème de sécurité détecté.")
    for f in report.findings:
        badge = "CONNU" if f.severity == Severity.KNOWN else f.severity.value.upper()
        lines.extend(
            [
                f"### [{badge}] {f.title} (`{f.id}`)",
                f"- **Catégorie** : {f.category}",
                f"- **Résumé** : {f.summary}",
                f"- **Explication** : {f.ai_explanation or f.explanation}",
                f"- **Recommandation** : {f.recommendation}",
            ]
        )
        if f.is_known:
            orig = f.original_severity.value.upper() if f.original_severity else "?"
            reason_txt = f" — Motif : {f.known_reason}" if f.known_reason else ""
            lines.append(f"- **Statut** : Validé comme connu (sévérité d'origine : `{orig}`{reason_txt})")
        if f.evidence:
            lines.extend(["", "```text", f.evidence, "```"])
        if f.remediation:
            lines.append(f"- **Correctif disponible** ({f.remediation.risk_level.value}) : `{'; '.join(f.remediation.commands)}`")
        lines.append("")

    if report.network:
        lines.extend(
            [
                "## État réseau entrant & sortant",
                f"- **Mode de capture** : `{report.network.capture_mode}` ({report.network.capture_duration_seconds}s)",
                f"- **Ports en écoute** : {len(report.network.listening_sockets)}",
                f"- **Connexions actives observées** : {len(report.network.connections)}",
                f"- **Alertes de fuite sensible en clair** : {len(report.network.leak_alerts)}",
                "",
            ]
        )

    if report.command_log:
        ok_n = sum(1 for c in report.command_log if c.status == "ok")
        empty_n = sum(1 for c in report.command_log if c.status == "empty")
        denied_n = sum(1 for c in report.command_log if c.status == "denied")
        err_n = sum(1 for c in report.command_log if c.status in ("error", "timeout"))
        lines.extend(
            [
                f"## Journal des commandes lancées ({len(report.command_log)})",
                f"*OK : {ok_n} · Vides : {empty_n} · Accès refusé (sudo requis) : {denied_n} · Erreurs/Timeouts : {err_n}*",
                "",
                "| # | Phase | Type | Sudo | Statut | Durée | Commande / Sonde |",
                "|---|-------|------|------|--------|-------|------------------|",
            ]
        )
        for entry in report.command_log:
            safe_cmd = entry.command.replace("|", "\\|").replace("`", "'")
            lines.append(
                f"| {entry.index} | `{entry.phase}` | `{entry.kind}` | "
                f"{'oui' if entry.use_sudo else 'non'} | `{entry.status}` | {entry.duration_ms} ms | `{safe_cmd}` |"
            )
        lines.append("")

    return "\n".join(lines)


def run_full_audit(
    target: TargetConfig,
    ai_config: AIConfig,
    options: AuditOptions,
    *,
    executor: CommandExecutor | None = None,
    progress_callback: Callable[[str, int], None] | None = None,
) -> AuditReport:
    """Orchestrate a complete security audit on a local or remote Linux machine."""
    if not options.risk_acknowledged:
        raise ValueError(
            "Consentement requis : l'utilisateur doit confirmer avoir pris connaissance "
            "des risques système avant de lancer l'audit (risk_acknowledged=True)."
        )

    def _emit(step: str, pct: int) -> None:
        if progress_callback:
            progress_callback(step, pct)

    owned_executor = executor is None
    raw_exec = executor or create_executor(target)
    recorder = raw_exec if isinstance(raw_exec, RecordingExecutor) else RecordingExecutor(
        raw_exec, default_sudo=target.use_sudo
    )
    t_start = time.perf_counter()

    try:
        if target.use_sudo:
            _emit("Vérification de l'authentification sudo...", 4)
            verify_sudo_access(raw_exec, target)

        _emit("Détection du système Linux et des caractéristiques matérielles...", 10)
        with recorder.phase("os_detect"):
            os_info = detect_os(recorder)
        with recorder.phase("hardware"):
            hardware_info = collect_hardware_info(recorder)

        warnings: list[str] = [AUDIT_RISK_WARNING_FR]
        findings: list[Finding] = []
        vulnerabilities = []
        network_result = None
        pkg_stats: dict[str, int] = {}

        if not os_info.is_root and not target.use_sudo:
            warnings.append(
                "Audit exécuté sans privilèges root/sudo : certaines vérifications "
                "(pare-feu, /etc/sudoers, capture tcpdump, processus d'autres utilisateurs) "
                "peuvent être partielles."
            )

        if options.include_hardening:
            step_lbl = (
                "Analyse approfondie système (SSH, pare-feu, noyau, CPU, firmware, permissions, services)..."
                if options.deep_scan
                else "Analyse de la configuration système (SSH, pare-feu, noyau, permissions, services)..."
            )
            _emit(step_lbl, 24)
            with recorder.phase("hardening"):
                findings.extend(run_hardening_collectors(recorder, os_info, deep_scan=options.deep_scan))

        if options.include_containers:
            _emit("Audit des conteneurs Docker/Podman et sandboxes Flatpak/Snap...", 38)
            with recorder.phase("containers"):
                findings.extend(collect_container_and_sandbox_findings(recorder, os_info))

        if options.include_hygiene:
            hyg_lbl = (
                "Analyse approfondie hygiène poste/dev (clés SSH, .env/.pem/.key, persistance, SUID/SGID)..."
                if options.deep_scan
                else "Analyse hygiène poste/dev (clés SSH, secrets exposés, persistance, SUID)..."
            )
            _emit(hyg_lbl, 50)
            with recorder.phase("hygiene"):
                findings.extend(
                    collect_hygiene_and_persistence_findings(recorder, os_info, deep_scan=options.deep_scan)
                )

        if options.include_packages:
            pkg_lbl = (
                "Audit approfondi des paquets (intégrité dpkg/rpm + 100 % des paquets sur OSV.dev)..."
                if options.deep_scan
                else "Analyse des paquets logiciels et des vulnérabilités CVE..."
            )
            _emit(pkg_lbl, 62)
            with recorder.phase("packages"):
                pkg_findings, vulns, pkg_notes = collect_package_audit(
                    recorder,
                    os_info,
                    include_cve_lookup=options.include_cve_lookup,
                    deep_scan=options.deep_scan,
                    stats_out=pkg_stats,
                )
            findings.extend(pkg_findings)
            vulnerabilities = vulns
            warnings.extend(pkg_notes)

        if options.include_network:
            _emit("Analyse du trafic réseau entrant/sortant et recherche de fuites sensibles...", 76)
            with recorder.phase("network"):
                network_result, net_findings = collect_network_audit(
                    recorder,
                    capture_seconds=options.network_capture_seconds,
                )
            findings.extend(net_findings)

        apply_known_findings(findings, recorder.label)
        findings.sort(key=lambda f: SEVERITY_ORDER.get(f.severity, 99))
        score, grade = compute_security_score(findings)

        previous_report = find_previous_report(recorder.label)
        duration_sec = round(time.perf_counter() - t_start, 2)

        metadata: dict[str, object] = {
            "deep_scan": options.deep_scan,
            "hardening_checked": options.include_hardening,
            "commands_total": len(recorder.entries),
            "commands_denied": sum(1 for e in recorder.entries if e.status == "denied"),
        }
        metadata.update(pkg_stats)

        report = AuditReport(
            target_label=recorder.label,
            target_mode=target.mode,
            os_info=os_info,
            hardware=hardware_info,
            security_score=score,
            risk_grade=grade,
            risk_acknowledged=options.risk_acknowledged,
            deep_scan=options.deep_scan,
            scan_duration_seconds=duration_sec,
            warnings=warnings,
            findings=findings,
            vulnerabilities=vulnerabilities,
            network=network_result,
            command_log=list(recorder.entries),
            metadata=metadata,
        )

        if previous_report is not None:
            report.diff = compute_audit_diff(report, previous_report)

        if options.ask_ai:
            _emit(f"Analyse intelligente via {ai_config.provider.value}...", 88)
            report.ai_summary = analyze_report_with_ai(report, ai_config)
            report.scan_duration_seconds = round(time.perf_counter() - t_start, 2)

        _emit("Sauvegarde du rapport...", 96)
        save_report(report)
        _emit("Audit terminé.", 100)
        return report
    finally:
        if owned_executor:
            recorder.close()


def _refresh_report_posture(report: AuditReport) -> AuditReport:
    """Re-sort findings and recompute security score/grade after triage changes."""
    report.findings.sort(key=lambda f: SEVERITY_ORDER.get(f.severity, 99))
    score, grade = compute_security_score(report.findings)
    report.security_score = score
    report.risk_grade = grade
    save_report(report)
    return report


def acknowledge_report_finding(
    report_id_or_path: str,
    finding_id: str,
    *,
    reason: str = "",
    actor: str = "",
    scope_all_targets: bool = False,
) -> tuple[AuditReport, KnownFindingRule]:
    """Mark a finding in a saved report as KNOWN (non-critical), recalculate score, and record history."""
    report = load_report(report_id_or_path)
    report, rule = mark_finding_known(
        report,
        finding_id,
        reason=reason,
        actor=actor,
        scope_all_targets=scope_all_targets,
    )
    _refresh_report_posture(report)
    return report, rule


def reset_report_finding(
    finding_id: str,
    *,
    target_label: str | None = None,
    report_id_or_path: str | None = None,
    reason: str = "",
    actor: str = "",
) -> tuple[bool, AuditReport | None]:
    """Reset a known finding so it is re-evaluated normally, updating the report if provided."""
    report = load_report(report_id_or_path) if report_id_or_path else None
    effective_target = target_label or (report.target_label if report else "local")
    removed, updated_report = reset_known_finding(
        finding_id,
        target_label=effective_target,
        report=report,
        reason=reason,
        actor=actor,
    )
    if updated_report is not None:
        _refresh_report_posture(updated_report)
    return removed, updated_report
