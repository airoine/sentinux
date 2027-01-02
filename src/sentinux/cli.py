"""Sentinux CLI — Complete command-line security auditor for Ubuntu, Debian & Fedora."""

import json
import os
from pathlib import Path
from typing import Optional

import typer
from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.prompt import Confirm, Prompt
from rich.table import Table

from sentinux import __version__
from sentinux.ai.analyzer import preview_ai_payload
from sentinux.ai.provider import (
    list_available_models,
    list_ollama_models,
    resolve_default_or_latest_model,
    test_ai_connection,
)
from sentinux.audit_service import (
    acknowledge_report_finding,
    export_report_markdown,
    find_previous_report,
    list_saved_reports,
    load_report,
    reset_report_finding,
    run_full_audit,
)
from sentinux.collectors.hardware import collect_hardware_info
from sentinux.collectors.network import collect_network_audit
from sentinux.config import (
    clear_saved_ai_model_pref,
    get_saved_ai_model,
    get_saved_ai_provider,
    list_saved_ai_models,
    load_default_ai_config,
    save_ai_model_pref,
    save_ai_provider_pref,
)
from sentinux.diff_engine import compute_audit_diff
from sentinux.executors import SudoAuthError, create_executor, verify_sudo_access
from sentinux.i18n import (
    LANGUAGE_ORDER,
    SUPPORTED_LANGUAGES,
    detect_system_language,
    get_active_language,
    set_active_language,
    t,
)
from sentinux.known_findings import load_known_store
from sentinux.models import (
    AIConfig,
    AIProviderType,
    AuditDiff,
    AuditOptions,
    AuditReport,
    HardwareInfo,
    NetworkAuditResult,
    ScheduleConfig,
    Severity,
    TargetConfig,
    TargetMode,
)
from sentinux.scheduler import (
    disable_schedule,
    disable_tray_icon,
    enable_schedule,
    enable_tray_icon,
    get_schedule_status,
    load_schedule_config,
    run_scheduled_watch_audit,
    send_desktop_notification,
)
from sentinux.script_generator import (
    generate_remediation_script,
    list_generated_scripts,
    load_generated_script,
)
from sentinux.secrets_vault import delete_api_key, list_stored_providers, store_api_key

app = typer.Typer(
    name="sentinux",
    help="Sentinux — Auditeur et assistant de sécurité Linux (Ubuntu/Debian/Fedora) avec IA locale ou API.",
    no_args_is_help=True,
)
schedule_app = typer.Typer(
    name="schedule",
    help="Gère la surveillance planifiée légère (timer systemd --user) et les notifications bureau.",
    no_args_is_help=True,
)
app.add_typer(schedule_app, name="schedule")
console = Console()

SEV_STYLE: dict[Severity, str] = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH: "red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim",
    Severity.KNOWN: "bold green",
}


def _build_target(
    ssh: Optional[str],
    ssh_port: int,
    ssh_key: Optional[str],
    ssh_password: Optional[str],
    use_sudo: bool,
    sudo_password: Optional[str] = None,
    ask_ssh_pass: bool = False,
    ask_sudo_pass: bool = False,
) -> TargetConfig:
    resolved_ssh_pw = ssh_password
    if ssh and ask_ssh_pass and not resolved_ssh_pw:
        resolved_ssh_pw = Prompt.ask("Mot de passe SSH (saisie masquée)", password=True)

    resolved_sudo_pw = sudo_password
    if (use_sudo or ask_sudo_pass) and ask_sudo_pass and not resolved_sudo_pw:
        resolved_sudo_pw = Prompt.ask("Mot de passe sudo (saisie masquée)", password=True)
        use_sudo = True

    if not ssh:
        return TargetConfig(
            mode=TargetMode.LOCAL,
            use_sudo=use_sudo,
            sudo_password=resolved_sudo_pw,
        )

    if "@" in ssh:
        username, host = ssh.split("@", 1)
    else:
        username, host = None, ssh
    return TargetConfig(
        mode=TargetMode.SSH,
        host=host,
        port=ssh_port,
        username=username,
        key_path=ssh_key,
        password=resolved_ssh_pw,
        use_sudo=use_sudo,
        sudo_password=resolved_sudo_pw,
    )


def _format_machine_label(hw: HardwareInfo, *, include_parens_model: bool = False) -> str:
    """Build a clean machine label without duplicating vendor prefixes (e.g. Raspberry Pi)."""
    primary = hw.product_version or hw.model_name
    if hw.vendor and primary and primary.lower().startswith(hw.vendor.lower()):
        label = primary
    elif include_parens_model:
        label = " ".join(
            x
            for x in (
                hw.vendor,
                hw.product_version,
                f"({hw.model_name})" if hw.model_name and hw.model_name != hw.product_version else "",
            )
            if x
        )
    else:
        label = " ".join(x for x in (hw.vendor, primary) if x)
    return label or hw.hostname


def _render_hardware_details(hw: HardwareInfo, title_label: str) -> None:
    """Render full PC/server hardware specifications (BIOS/Firmware, CPU, RAM, disks, mounts, GPU, net, battery)."""
    machine = _format_machine_label(hw, include_parens_model=True)
    is_arm_fw = any(k in (hw.boot_mode or "").lower() for k in ("arm", "eeprom", "device tree"))
    fw_label = "Firmware / Boot" if is_arm_fw else "BIOS / UEFI"
    fw_date_part = f" (date : [cyan]{hw.bios_date}[/cyan])" if hw.bios_date else ("" if is_arm_fw else " (date : [cyan]?[/cyan])")
    cpu_freq: list[str] = []
    if hw.cpu_cur_mhz:
        cpu_freq.append(f"actuelle {hw.cpu_cur_mhz / 1000:.2f} GHz")
    if hw.cpu_min_mhz and hw.cpu_max_mhz:
        cpu_freq.append(f"plage {hw.cpu_min_mhz / 1000:.2f}–{hw.cpu_max_mhz / 1000:.2f} GHz")
    caches = " · ".join(
        f"{lbl}: {val}"
        for lbl, val in (("L1", hw.cpu_cache_l1), ("L2", hw.cpu_cache_l2), ("L3", hw.cpu_cache_l3))
        if val
    )
    ram_extra = f" ({hw.ram_type} {hw.ram_speed})".strip() if (hw.ram_type or hw.ram_speed) else ""

    board_lbl = f"{hw.board_vendor} {hw.board_name}".strip()
    lines = [
        f"[bold]Machine :[/bold] {machine}   [dim]{hw.chassis_type}[/dim]",
        f"[bold]{'SoC / Carte' if is_arm_fw else 'Carte mère'} :[/bold] {board_lbl or '?'}",
        f"[bold]{fw_label} :[/bold] {hw.bios_vendor} [cyan]{hw.bios_version or '?'}[/cyan]{fw_date_part} | "
        f"{hw.boot_mode} | Secure Boot : {hw.secure_boot} | TPM : {hw.tpm_version}",
        f"[bold]Système :[/bold] {hw.os_name or '?'} | Noyau {hw.kernel} ({hw.arch}) | Uptime : {hw.uptime_human or '?'} | Charge : {hw.load_avg or '?'}",
        f"[bold]Date système :[/bold] {hw.system_time or '?'}"
        + (f" | Bureau : {hw.desktop_env} ({hw.display_server})" if hw.desktop_env else ""),
        f"[bold]CPU :[/bold] {hw.cpu_model or '?'} — {hw.cpu_cores} cœurs / {hw.cpu_threads} threads"
        + (f" ({', '.join(cpu_freq)})" if cpu_freq else "")
        + (f" | Temp : {hw.cpu_temp_c} °C" if hw.cpu_temp_c is not None else ""),
    ]
    if caches or hw.cpu_virtualization:
        extra_cpu = []
        if caches:
            extra_cpu.append(f"Caches : {caches}")
        if hw.cpu_virtualization:
            extra_cpu.append(f"Virtualisation : {hw.cpu_virtualization}")
        lines.append(f"[bold]CPU détails :[/bold] {' | '.join(extra_cpu)}")
    lines.extend(
        [
            f"[bold]RAM :[/bold] {hw.ram_used_gb} / {hw.ram_total_gb} Go ({hw.ram_percent}%) {ram_extra}"
            + (f" | Swap : {hw.swap_used_gb}/{hw.swap_total_gb} Go" if hw.swap_total_gb else ""),
            f"[bold]GPU :[/bold] {', '.join(hw.gpus) or 'non détecté'}",
        ]
    )
    console.print(Panel("\n".join(lines), title=f"Caractéristiques PC — {title_label}", border_style="cyan"))

    if hw.ram_modules:
        rt = Table(title="Barrettes RAM (dmidecode)", box=box.SIMPLE_HEAD)
        rt.add_column("Emplacement")
        rt.add_column("Capacité")
        rt.add_column("Type")
        rt.add_column("Vitesse")
        rt.add_column("Format")
        rt.add_column("Fabricant")
        for m in hw.ram_modules:
            rt.add_row(
                m.locator,
                f"{m.size_gb} Go",
                m.memory_type or "-",
                m.speed_mts or "-",
                m.form_factor or "-",
                m.manufacturer or "-",
            )
        console.print(rt)
    elif hw.ram_details_note:
        console.print(f"[dim]Note RAM : {hw.ram_details_note}[/dim]")

    if hw.disks:
        dt = Table(title="Stockage & Disques", box=box.SIMPLE_HEAD)
        dt.add_column("Périphérique")
        dt.add_column("Type")
        dt.add_column("Transport")
        dt.add_column("Taille")
        dt.add_column("Modèle")
        dt.add_column("Chiffrement")
        dt.add_column("Montages")
        for d in hw.disks:
            dt.add_row(
                d.name,
                d.disk_type,
                d.transport or "-",
                f"{d.size_gb} Go",
                d.model,
                "[green]LUKS[/green]" if d.encrypted_luks else "[dim]Non[/dim]",
                ", ".join(d.mountpoints) or "-",
            )
        console.print(dt)

    if hw.mounts:
        mt = Table(title="Partitions montées", box=box.SIMPLE_HEAD)
        mt.add_column("Montage")
        mt.add_column("Système de fichiers")
        mt.add_column("Type")
        mt.add_column("Utilisé / Total")
        mt.add_column("Libre")
        for mp in hw.mounts[:15]:
            mt.add_row(
                mp.mountpoint,
                mp.filesystem,
                mp.fstype,
                f"{mp.used_gb} / {mp.size_gb} Go ({mp.used_percent:.0f}%)",
                f"{mp.avail_gb} Go",
            )
        console.print(mt)

    if hw.network_interfaces:
        nt = Table(title=f"Interfaces réseau matérielles ({len(hw.network_interfaces)})", box=box.SIMPLE_HEAD)
        nt.add_column("Interface")
        nt.add_column("Type")
        nt.add_column("État")
        nt.add_column("IPv4")
        nt.add_column("Débit")
        for iface in hw.network_interfaces[:15]:
            st = "[green]UP[/green]" if iface.state == "UP" else f"[dim]{iface.state}[/dim]"
            nt.add_row(iface.name, iface.kind, st, iface.ipv4 or "-", iface.speed_mbps or "-")
        console.print(nt)

    if hw.batteries:
        for b in hw.batteries:
            health = f" | Santé : {b.health_percent}%" if b.health_percent is not None else ""
            cyc = f" | Cycles : {b.cycle_count}" if b.cycle_count is not None else ""
            console.print(f"[bold]Batterie {b.name} :[/bold] {b.capacity_percent}% ({b.status}){health}{cyc}")


def _render_network_details(net: NetworkAuditResult, title_label: str) -> None:
    """Render full network audit details (DNS, active connections, listening ports, leak alerts)."""
    exposed_count = sum(1 for s in net.listening_sockets if s.exposed_externally)
    console.print(
        Panel(
            f"Mode : [bold]{net.capture_mode}[/bold] ({net.capture_duration_seconds}s) | "
            f"Ports en écoute : [bold]{len(net.listening_sockets)}[/bold] (exposés : [bold]{exposed_count}[/bold]) | "
            f"Connexions : [bold]{len(net.connections)}[/bold] | "
            f"Alertes fuites : [bold red]{len(net.leak_alerts)}[/bold red]\n"
            f"Serveurs DNS : {', '.join(net.dns_servers) or 'non détectés'}",
            title=f"Analyse Réseau — {title_label}",
            border_style="blue",
        )
    )

    if net.leak_alerts:
        for alert in net.leak_alerts:
            console.print(
                f"  [bold red]FUITE SENSIBLE [{alert.leak_type}][/bold red] {alert.source} -> {alert.destination} "
                f"| {alert.description} [dim](masqué : {alert.redacted_sample})[/dim]"
            )

    if net.dns_queries_observed:
        domains = ", ".join(net.dns_queries_observed[:30])
        more = f" (+{len(net.dns_queries_observed) - 30})" if len(net.dns_queries_observed) > 30 else ""
        console.print(f"[bold]Requêtes DNS observées :[/bold] {domains}{more}")

    if net.connections:
        ct = Table(title=f"Connexions Entrantes & Sortantes ({len(net.connections)})", box=box.SIMPLE_HEAD)
        ct.add_column("Sens")
        ct.add_column("Processus")
        ct.add_column("Local")
        ct.add_column("Destination")
        ct.add_column("Portée")
        ct.add_column("Chiffré")
        ct.add_column("Alerte")
        for c in net.connections[:50]:
            ct.add_row(
                "ENTRANT" if c.direction == "inbound" else "SORTANT",
                f"{c.process_name} ({c.pid or '?'})",
                f"{c.local_address}:{c.local_port}",
                f"{c.remote_address}:{c.remote_port}",
                "LAN" if c.is_private_ip else "[yellow]PUBLIC[/yellow]",
                "[green]TLS/SSH[/green]" if c.is_encrypted_protocol else "[yellow]Clair/Inconnu[/yellow]",
                f"[red]{c.suspicious_reason}[/red]" if c.suspicious_reason else "[dim]OK[/dim]",
            )
        console.print(ct)

    if net.listening_sockets:
        st = Table(title=f"Ports en écoute ({len(net.listening_sockets)})", box=box.SIMPLE_HEAD)
        st.add_column("Proto")
        st.add_column("Adresse:Port")
        st.add_column("Processus (PID)")
        st.add_column("Exposition")
        for s in net.listening_sockets[:50]:
            exp = "[bold red]EXPOSÉ[/bold red]" if s.exposed_externally else "[green]Localhost[/green]"
            st.add_row(s.protocol.upper(), f"{s.local_address}:{s.local_port}", f"{s.process_name} ({s.pid or '?'})", exp)
        console.print(st)

    for note in net.notes:
        console.print(f"[dim]Note : {note}[/dim]")


def _render_cves_table(report: AuditReport) -> None:
    if not report.vulnerabilities:
        console.print("[green]Aucune CVE connue détectée dans les paquets analysés.[/green]")
        return
    ct = Table(title=f"Vulnérabilités CVE détectées ({len(report.vulnerabilities)})", box=box.ROUNDED)
    ct.add_column("Sévérité", width=10)
    ct.add_column("Paquet")
    ct.add_column("Version")
    ct.add_column("Correctif")
    ct.add_column("CVE", no_wrap=True)
    ct.add_column("Résumé")
    for v in report.vulnerabilities:
        style = SEV_STYLE.get(v.severity, "white")
        if v.fixed_version:
            fix_lbl = f"[green]→ {v.fixed_version}[/green]"
        elif v.fix_available is True:
            fix_lbl = "[yellow]MAJ disponible[/yellow]"
        elif v.fix_available is False:
            fix_lbl = "[dim]Aucun (suivi distro)[/dim]"
        else:
            fix_lbl = "[dim]Non vérifié[/dim]"
        ct.add_row(
            f"[{style}]{v.severity.value.upper()}[/{style}]",
            v.package_name,
            v.installed_version,
            fix_lbl,
            v.cve_id,
            v.summary,
        )
    console.print(ct)


def _render_diff_panel(diff: AuditDiff) -> None:
    """Render baseline diff vs previous audit report."""
    delta_style = "bold red" if diff.score_delta < 0 else ("bold green" if diff.score_delta > 0 else "dim")
    lines = [
        f"[bold]Rapport précédent :[/bold] {diff.previous_report_id} ({diff.previous_created_at[:19]}) — "
        f"Score précédent : {diff.previous_score}/100 ({diff.previous_grade}) | "
        f"Évolution : [{delta_style}]{diff.score_delta:+d} pt(s)[/{delta_style}]",
        f"[bold]Nouvelles failles :[/bold] {len(diff.new_findings)} | "
        f"[bold]Failles résolues :[/bold] {len(diff.resolved_findings)} | "
        f"[bold]Nouveaux ports exposés :[/bold] {len(diff.new_exposed_ports)} | "
        f"[bold]Nouvelles CVE :[/bold] {len(diff.new_cves)}",
    ]
    if diff.new_finding_titles:
        lines.append("\n[bold red]Nouveaux problèmes :[/bold red]")
        for item in diff.new_finding_titles[:10]:
            lines.append(f"  + {item}")
    if diff.severity_escalations:
        lines.append("\n[bold yellow]Aggravations de sévérité :[/bold yellow]")
        for item in diff.severity_escalations[:10]:
            lines.append(f"  ! {item}")
    if diff.new_exposed_ports:
        lines.append("\n[bold red]Nouveaux ports exposés :[/bold red] " + ", ".join(diff.new_exposed_ports[:8]))
    if diff.new_cves:
        lines.append("\n[bold yellow]Nouvelles CVE :[/bold yellow] " + ", ".join(diff.new_cves[:8]))
    if diff.resolved_finding_titles:
        lines.append("\n[bold green]Problèmes résolus :[/bold green]")
        for item in diff.resolved_finding_titles[:10]:
            lines.append(f"  - {item}")
    border = "red" if diff.has_regressions else ("green" if diff.resolved_findings or diff.score_delta > 0 else "blue")
    title = "Évolution depuis l'audit précédent (Diff — Régression détectée)" if diff.has_regressions else "Évolution depuis l'audit précédent (Diff)"
    console.print(Panel("\n".join(lines), title=title, border_style=border))


def _render_command_log(
    report: AuditReport,
    *,
    phase_filter: str = "",
    status_filter: str = "all",
    search_query: str = "",
) -> None:
    """Render the full audit execution log (commands, file reads, OSV API batches)."""
    entries = report.command_log
    mode_lbl = "[bold magenta]Approfondi (Deep Scan)[/bold magenta]" if report.deep_scan else "[cyan]Standard[/cyan]"
    dur_lbl = f"{report.scan_duration_seconds:.2f}s" if report.scan_duration_seconds else "n/a"
    pkg_tot = report.metadata.get("packages_total")
    pkg_chk = report.metadata.get("packages_osv_checked")
    pkg_part = f"   |   [bold]Paquets OSV.dev :[/bold] {pkg_chk}/{pkg_tot}" if pkg_tot is not None else ""

    if not entries:
        console.print(
            Panel(
                f"[dim]Aucun journal de commandes enregistré dans le rapport {report.report_id} "
                f"(rapport généré par une version antérieure).[/dim]",
                title="Journal des commandes d'audit",
                border_style="dim",
            )
        )
        return

    ok_n = sum(1 for e in entries if e.status == "ok")
    empty_n = sum(1 for e in entries if e.status == "empty")
    denied_n = sum(1 for e in entries if e.status == "denied")
    err_n = sum(1 for e in entries if e.status in ("error", "timeout"))

    summary_lines = [
        f"[bold]Rapport :[/bold] {report.report_id} ({report.target_label})   |   "
        f"[bold]Mode :[/bold] {mode_lbl}   |   [bold]Durée :[/bold] {dur_lbl}{pkg_part}",
        f"[bold]Total sondes :[/bold] {len(entries)}   |   "
        f"[green]OK : {ok_n}[/green]   |   [dim]Vides : {empty_n}[/dim]   |   "
        f"[yellow]Accès refusé (sudo requis) : {denied_n}[/yellow]   |   [red]Erreurs/Timeouts : {err_n}[/red]",
    ]
    if denied_n > 0:
        summary_lines.append(
            "[yellow]Astuce : relancez avec `--sudo` (ou `--ask-sudo-pass`) pour exécuter les vérifications refusées.[/yellow]"
        )
    console.print(Panel("\n".join(summary_lines), title="Journal des commandes lancées", border_style="cyan"))

    p_norm = phase_filter.strip().lower()
    s_norm = status_filter.strip().lower()
    q_norm = search_query.strip().lower()
    filtered = []
    for e in entries:
        if p_norm and e.phase.lower() != p_norm:
            continue
        if s_norm and s_norm != "all":
            if s_norm == "api":
                if e.kind != "api":
                    continue
            elif e.status.lower() != s_norm:
                continue
        if q_norm and q_norm not in f"{e.phase} {e.kind} {e.command} {e.note}".lower():
            continue
        filtered.append(e)

    if not filtered:
        console.print("[dim]Aucune commande ne correspond aux filtres appliqués.[/dim]")
        return

    status_style = {
        "ok": "green",
        "empty": "dim",
        "denied": "bold yellow",
        "error": "red",
        "timeout": "bold red",
    }
    tbl = Table(
        title=f"Commandes exécutées ({len(filtered)}/{len(entries)})",
        box=box.SIMPLE_HEAD,
        show_lines=False,
    )
    tbl.add_column("#", style="dim", width=4, justify="right")
    tbl.add_column("Phase", width=11)
    tbl.add_column("Type", width=6)
    tbl.add_column("Sudo", width=5)
    tbl.add_column("Statut", width=8)
    tbl.add_column("Durée", width=8, justify="right")
    tbl.add_column("Lignes", width=6, justify="right")
    tbl.add_column("Commande / Sonde")

    kind_map = {
        "command": "CMD",
        "read_file": "FILE",
        "file_exists": "TEST",
        "command_exists": "TEST",
        "api": "API",
    }
    for e in filtered:
        st_color = status_style.get(e.status, "white")
        cmd_txt = e.command
        if e.note and e.status != "ok":
            cmd_txt = f"{e.command}  [dim]({e.note})[/dim]"
        elif e.note and e.kind == "api":
            cmd_txt = f"{e.command}  [dim]({e.note})[/dim]"
        tbl.add_row(
            str(e.index),
            e.phase or "-",
            kind_map.get(e.kind, e.kind.upper()),
            "[cyan]sudo[/cyan]" if e.use_sudo else "[dim]-[/dim]",
            f"[{st_color}]{e.status.upper()}[/{st_color}]",
            f"{e.duration_ms} ms",
            str(e.output_lines),
            cmd_txt,
        )
    console.print(tbl)


def _render_report_summary(
    report: AuditReport,
    *,
    severity_filter: str = "all",
    search_query: str = "",
    show_details: bool = False,
) -> None:
    grade_color = {
        "A": "bold green",
        "B": "green",
        "C": "yellow",
        "D": "orange1",
        "F": "bold red",
    }.get(report.risk_grade, "white")

    hw_line = ""
    if report.hardware:
        hw = report.hardware
        machine = _format_machine_label(hw)
        speed = f"{hw.cpu_max_mhz / 1000:.2f} GHz" if hw.cpu_max_mhz else (f"{hw.cpu_cur_mhz / 1000:.2f} GHz" if hw.cpu_cur_mhz else "?")
        disks = ", ".join(f"{d.disk_type} {d.size_gb} Go" for d in hw.disks[:3]) or "?"
        is_arm_fw = any(k in (hw.boot_mode or "").lower() for k in ("arm", "eeprom", "device tree"))
        fw_tag = (
            f"Firmware {hw.bios_version or hw.boot_mode}" + (f" ({hw.bios_date})" if hw.bios_date else "")
            if is_arm_fw
            else f"BIOS {hw.bios_version or '?'} ({hw.bios_date or '?'})"
        )
        hw_line = (
            f"\n[bold]Matériel :[/bold] {machine} | {fw_tag} | "
            f"CPU {hw.cpu_cores}C/{hw.cpu_threads}T ({speed}) | RAM {hw.ram_total_gb} Go | {disks}"
        )

    crit_high = sum(1 for f in report.findings if f.severity in (Severity.CRITICAL, Severity.HIGH))
    known_n = sum(1 for f in report.findings if f.is_known)
    cve_n = len(report.vulnerabilities)
    cve_fixable = sum(1 for v in report.vulnerabilities if v.fix_available is True)
    cve_unfixed = sum(1 for v in report.vulnerabilities if v.fix_available is False)
    cve_unknown = cve_n - cve_fixable - cve_unfixed
    if cve_unfixed > 0 or cve_fixable > 0:
        cve_parts = [f"{cve_fixable} corrigible(s)", f"{cve_unfixed} sans correctif"]
        if cve_unknown > 0:
            cve_parts.append(f"{cve_unknown} non vérifiée(s)")
        cve_txt = f"{cve_n} ({', '.join(cve_parts)})"
    else:
        cve_txt = str(cve_n)
    mode_txt = "[bold magenta]Approfondi (Deep Scan)[/bold magenta]" if report.deep_scan else "Standard"
    dur_txt = f"{report.scan_duration_seconds:.1f}s" if report.scan_duration_seconds else "n/a"
    cmd_n = len(report.command_log)
    denied_n = sum(1 for e in report.command_log if e.status == "denied")
    pkg_tot = report.metadata.get("packages_total")
    pkg_chk = report.metadata.get("packages_osv_checked")
    pkg_cov_txt = f"   [bold]Paquets OSV :[/bold] {pkg_chk}/{pkg_tot}" if pkg_tot is not None else ""
    cmd_line = ""
    if cmd_n > 0:
        denied_part = f" ([yellow]{denied_n} accès refusé(s) sans sudo[/yellow])" if denied_n else ""
        cmd_line = (
            f"\n[bold]Audit :[/bold] Mode {mode_txt} ({dur_txt})   "
            f"[bold]Commandes :[/bold] {cmd_n}{denied_part}{pkg_cov_txt}   "
            f"[dim](détail : sentinux log {report.report_id})[/dim]"
        )
    header = (
        f"[bold]Cible :[/bold] {report.target_label}   "
        f"[bold]OS :[/bold] {report.os_info.distro_name} ({report.os_info.kernel})\n"
        f"[bold]Outils :[/bold] paquets={report.os_info.package_manager} | "
        f"pare-feu={report.os_info.firewall_tool} | MAC={report.os_info.mac_system}{hw_line}{cmd_line}\n"
        f"[bold]Score :[/bold] [{grade_color}]{report.security_score}/100 (Note {report.risk_grade})[/{grade_color}]   "
        f"[bold]Critique/Élevé :[/bold] {crit_high}   [bold]Connues :[/bold] {known_n}   "
        f"[bold]CVE :[/bold] {cve_txt}   [bold]ID Rapport :[/bold] {report.report_id}\n"
        f"[dim]{t('score_scale_legend')}[/dim]"
    )
    console.print(Panel(header, title="Bilan de Sécurité Sentinux", border_style="cyan"))

    if report.diff:
        _render_diff_panel(report.diff)

    if report.ai_summary:
        ai_lines = [report.ai_summary.executive_summary]
        if report.ai_summary.top_priorities:
            ai_lines.append("\n[bold]Priorités :[/bold]")
            for item in report.ai_summary.top_priorities:
                ai_lines.append(f"  • {item}")
        if report.ai_summary.network_assessment:
            ai_lines.append(f"\n[bold]Réseau :[/bold] {report.ai_summary.network_assessment}")
        if report.ai_summary.raw_error:
            ai_lines.append(f"\n[yellow]Note IA :[/yellow] {report.ai_summary.raw_error}")
        shield_info = (
            f" — anonymisé ({report.ai_summary.redactions_count} élément(s) masqué(s))"
            if report.ai_summary.scrubbed
            else ""
        )
        title = f"Analyse IA ({report.ai_summary.provider_used} / {report.ai_summary.model_used}{shield_info})"
        console.print(Panel("\n".join(ai_lines), title=title, border_style="magenta"))

    sev_norm = severity_filter.strip().lower()
    q_norm = search_query.strip().lower()
    filtered = []
    for f in report.findings:
        if sev_norm and sev_norm != "all" and f.severity.value != sev_norm:
            continue
        if q_norm:
            hay = f"{f.id} {f.title} {f.category} {f.summary} {f.explanation} {f.known_reason}".lower()
            if q_norm not in hay:
                continue
        filtered.append(f)

    table = Table(
        title=f"Problèmes détectés ({len(filtered)}/{len(report.findings)})",
        box=box.ROUNDED,
        show_lines=True,
    )
    table.add_column("#", style="dim", width=3)
    table.add_column("Sévérité", width=10)
    table.add_column("Catégorie", width=12)
    table.add_column("Problème & Explication")
    table.add_column("Correctif", width=16)

    for idx, f in enumerate(filtered, 1):
        style = SEV_STYLE.get(f.severity, "white")
        sev_label = "CONNU" if f.severity == Severity.KNOWN else f.severity.value.upper()
        known_line = ""
        if f.is_known:
            orig = f.original_severity.value.upper() if f.original_severity else "?"
            reason_txt = f" — Motif : {f.known_reason}" if f.known_reason else ""
            known_line = f"\n[green]Validé comme connu (origine: {orig}{reason_txt})[/green]"
        extra_lines = ""
        if show_details:
            parts: list[str] = []
            if f.explanation and f.explanation != f.summary:
                parts.append(f"Explication : {f.explanation}")
            if f.recommendation:
                parts.append(f"Recommandation : {f.recommendation}")
            if f.evidence:
                parts.append(f"Preuve : {f.evidence[:300]}")
            action = f.ai_remediation or f.remediation
            if action and action.commands:
                parts.append(f"Commandes ({action.source}) : {'; '.join(action.commands)}")
                if action.crash_warning:
                    parts.append(f"Attention : {action.crash_warning}")
            if parts:
                extra_lines = "\n[dim]" + "\n".join(parts) + "[/dim]"
        detail = f"[bold]{f.title}[/bold] [dim]({f.id})[/dim]\n[dim]{f.ai_explanation or f.summary}[/dim]{known_line}{extra_lines}"
        action = f.ai_remediation or f.remediation
        fix_label = (
            "[green]Ignoré (connu)[/green]"
            if f.is_known
            else (
                f"[green]Script ({action.risk_level.value})[/green]"
                if action
                else "[dim]Manuel / IA[/dim]"
            )
        )
        table.add_row(str(idx), f"[{style}]{sev_label}[/{style}]", f.category, detail, fix_label)

    if filtered:
        console.print(table)
    elif report.findings:
        console.print("[dim]Aucun problème ne correspond aux filtres appliqués.[/dim]")
    else:
        console.print("[bold green]Aucun problème majeur détecté ![/bold green]")

    if report.network:
        net = report.network
        net_panel = (
            f"Mode : [bold]{net.capture_mode}[/bold] ({net.capture_duration_seconds}s) | "
            f"Ports en écoute : [bold]{len(net.listening_sockets)}[/bold] | "
            f"Connexions actives : [bold]{len(net.connections)}[/bold] | "
            f"Alertes fuite en clair : [bold red]{len(net.leak_alerts)}[/bold red]\n"
            f"Serveurs DNS : {', '.join(net.dns_servers) or 'non détectés'}"
        )
        console.print(Panel(net_panel, title="État Réseau Entrant & Sortant", border_style="blue"))
        for alert in net.leak_alerts[:10]:
            console.print(
                f"  [bold red]FUITE ({alert.leak_type})[/bold red] -> {alert.destination} "
                f"[dim](échantillon masqué : {alert.redacted_sample})[/dim]"
            )


def _interactive_script_flow(
    report: AuditReport,
    ai_config: AIConfig,
    output: Optional[Path] = None,
    use_ai: bool = True,
) -> None:
    """Let the admin choose findings and generate a commented Bash script (read-only)."""
    active = [f for f in report.findings if not f.is_known]
    if not active:
        console.print("[green]Aucun problème actif à corriger.[/green]")
        return

    console.print("\n[bold cyan]Sélection des problèmes à inclure dans le script de correction (lecture seule) :[/bold cyan]")
    for idx, f in enumerate(active, 1):
        console.print(f"  [{idx}] ({f.severity.value.upper()}) {f.title} [dim]({f.id})[/dim]")

    raw_choice = Prompt.ask(
        "\nEntrez les numéros séparés par des virgules (ex: 1,3), 'all' ou 'q' pour quitter",
        default="all",
    ).strip()
    if raw_choice.lower() in ("q", "quit", ""):
        return

    selected_ids: list[str] = []
    if raw_choice.lower() == "all":
        selected_ids = [f.id for f in active]
    else:
        for token in raw_choice.split(","):
            token = token.strip()
            if token.isdigit():
                i = int(token) - 1
                if 0 <= i < len(active):
                    selected_ids.append(active[i].id)

    if not selected_ids:
        console.print("[yellow]Aucun problème valide sélectionné.[/yellow]")
        return

    effective_ai = use_ai and ai_config.provider != AIProviderType.NONE
    with console.status("[bold cyan]Génération du script de correction...[/bold cyan]"):
        record = generate_remediation_script(
            report,
            selected_ids,
            ai_config=ai_config,
            use_ai=effective_ai,
            output_path=output,
        )

    console.print(
        Panel(
            f"[bold green]Script généré (Sentinux n'a rien modifié sur le système) :[/bold green]\n"
            f"  Fichier : [cyan]{record.script_path}[/cyan]\n"
            f"  Simulation par défaut (sans sudo) : [bold]bash {record.script_path}[/bold]\n"
            f"  Appliquer après relecture         : [bold]sudo bash {record.script_path} --apply[/bold] [dim](ou --exec)[/dim]",
            title="Script de correction prêt",
            border_style="green",
        )
    )


@app.command()
def version() -> None:
    """Affiche la version de Sentinux."""
    console.print(f"Sentinux v{__version__}")


def _resolve_cli_ai_config(
    *,
    ai_provider: Optional[AIProviderType],
    ai_model: Optional[str],
    ai_url: Optional[str],
    ai_key: Optional[str],
    no_scrub: bool,
    active_lang: str,
    ai_auth_header: Optional[str],
    ai_auth_scheme: Optional[str],
    strict_cloud: bool,
) -> AIConfig:
    """Resolve CLI AI config: persist explicit model choice, or auto-pick latest released model."""
    cfg = load_default_ai_config(
        provider=ai_provider,
        model=ai_model,
        base_url=ai_url,
        api_key=ai_key,
        privacy_scrub=not no_scrub,
        language=active_lang,
        auth_header_name=ai_auth_header,
        auth_scheme=ai_auth_scheme,
        strict_cloud_mode=strict_cloud,
    )
    if cfg.provider != AIProviderType.NONE:
        if ai_model:
            save_ai_model_pref(cfg.provider, cfg.model)
        else:
            if ai_provider is not None:
                save_ai_provider_pref(cfg.provider)
            if not get_saved_ai_model(cfg.provider):
                cfg.model = resolve_default_or_latest_model(cfg)
    return cfg


@app.command()
def lang(
    code: Optional[str] = typer.Argument(
        None,
        help="Code langue à enregistrer : en, fr, es, de (laisser vide pour afficher la langue active).",
    ),
) -> None:
    """Affiche ou définit la langue par défaut de Sentinux (en, fr, es, de)."""
    if not code:
        active = get_active_language()
        sys_lang = detect_system_language()
        choices = ", ".join(f"{c} ({SUPPORTED_LANGUAGES[c]})" for c in LANGUAGE_ORDER)
        console.print(
            f"[bold]Langue active :[/bold] [cyan]{active}[/cyan] ({SUPPORTED_LANGUAGES.get(active, active)})\n"
            f"[bold]Langue détectée du système :[/bold] {sys_lang} ({SUPPORTED_LANGUAGES.get(sys_lang, sys_lang)})\n"
            f"[dim]Langues supportées : {choices}[/dim]"
        )
        return

    norm = code.strip().lower().replace("-", "_").split("_")[0]
    if norm not in SUPPORTED_LANGUAGES:
        console.print(
            f"[red]Langue non supportée : {code}[/red]. Valeurs acceptées : {', '.join(LANGUAGE_ORDER)}."
        )
        raise typer.Exit(code=1)
    saved = set_active_language(norm, persist=True)
    console.print(
        f"[green]Langue enregistrée :[/green] {saved} ({SUPPORTED_LANGUAGES[saved]})"
    )


@app.command()
def model(
    provider: Optional[AIProviderType] = typer.Argument(
        None,
        help="Fournisseur IA (ollama, openai, anthropic, gemini, mistral, openrouter, custom).",
    ),
    model_name: Optional[str] = typer.Argument(
        None,
        help="Nom du modèle à définir par défaut pour les prochains lancements.",
    ),
    reset: bool = typer.Option(
        False,
        "--reset",
        help="Effacer le modèle enregistré pour revenir automatiquement au dernier modèle sorti.",
    ),
) -> None:
    """Affiche, définit ou réinitialise le modèle IA par défaut (partagé entre CLI et GUI)."""
    if reset:
        clear_saved_ai_model_pref(provider)
        if provider:
            console.print(
                f"[cyan]Modèle par défaut réinitialisé pour {provider.value}[/cyan] — le dernier modèle sorti sera sélectionné automatiquement."
            )
        else:
            console.print(
                "[cyan]Tous les modèles par défaut ont été réinitialisés[/cyan] — le dernier modèle sorti sera sélectionné automatiquement."
            )
        return

    if provider and model_name:
        if provider == AIProviderType.NONE:
            console.print("[red]Fournisseur invalide.[/red]")
            raise typer.Exit(code=1)
        save_ai_model_pref(provider, model_name)
        console.print(
            f"[green]Modèle par défaut enregistré :[/green] [bold]{provider.value}[/bold] → [cyan]{model_name}[/cyan] (appliqué au prochain lancement CLI & GUI)."
        )
        return

    if provider and not model_name:
        saved = get_saved_ai_model(provider)
        if saved:
            console.print(f"[bold]{provider.value}[/bold] : modèle par défaut enregistré = [cyan]{saved}[/cyan]")
        else:
            console.print(
                f"[bold]{provider.value}[/bold] : [dim]auto (dernier modèle sorti via API)[/dim]"
            )
        return

    saved_prov = get_saved_ai_provider()
    saved_map = list_saved_ai_models()
    console.print(
        f"[bold]Fournisseur IA par défaut :[/bold] [cyan]{saved_prov.value if saved_prov else 'non défini (offline en CLI / Ollama en GUI)'}[/cyan]"
    )
    if not saved_map:
        console.print("[dim]Aucun modèle figé : le dernier modèle sorti sera choisi automatiquement pour chaque fournisseur.[/dim]")
        return
    tbl = Table(title="Modèles IA par défaut enregistrés", box=box.SIMPLE_HEAD)
    tbl.add_column("Fournisseur")
    tbl.add_column("Modèle par défaut")
    for prov, mod in sorted(saved_map.items()):
        tbl.add_row(prov, f"[cyan]{mod}[/cyan]")
    console.print(tbl)


@app.command()
def audit(
    ssh: Optional[str] = typer.Option(None, "--ssh", help="Cible distante au format user@host."),
    ssh_port: int = typer.Option(22, "--ssh-port", help="Port SSH distant."),
    ssh_key: Optional[str] = typer.Option(None, "--ssh-key", help="Chemin vers la clé privée SSH."),
    ssh_password: Optional[str] = typer.Option(None, "--ssh-password", help="Mot de passe SSH (préférer clé ou --ask-ssh-pass)."),
    ask_ssh_pass: bool = typer.Option(False, "--ask-ssh-pass", help="Demander le mot de passe SSH de façon masquée."),
    use_sudo: bool = typer.Option(False, "--sudo", help="Utiliser sudo pour les sondes privilégiées."),
    sudo_password: Optional[str] = typer.Option(None, "--sudo-password", help="Mot de passe sudo (préférer --ask-sudo-pass)."),
    ask_sudo_pass: bool = typer.Option(False, "--ask-sudo-pass", help="Demander le mot de passe sudo de façon masquée."),
    ai_provider: Optional[AIProviderType] = typer.Option(
        None,
        "--ai-provider",
        help="Fournisseur IA : ollama, openai, anthropic, gemini, mistral, openrouter, custom, none (par défaut : fournisseur enregistré ou none).",
    ),
    ai_model: Optional[str] = typer.Option(None, "--ai-model", help="Modèle IA à utiliser (mémorisé pour les prochains lancements)."),
    ai_url: Optional[str] = typer.Option(None, "--ai-url", help="URL du serveur IA local ou endpoint custom."),
    ai_key: Optional[str] = typer.Option(None, "--ai-key", help="Clé API (sinon lue depuis le coffre chiffré ou l'environnement)."),
    ai_auth_header: Optional[str] = typer.Option(None, "--ai-auth-header", help="En-tête HTTP d'authentification personnalisé (ex. Authorization, X-API-Key)."),
    ai_auth_scheme: Optional[str] = typer.Option(None, "--ai-auth-scheme", help="Préfixe d'authentification HTTP (ex. Bearer ou vide)."),
    no_scrub: bool = typer.Option(False, "--no-scrub", help="Désactive l'anonymisation pour une IA locale (jamais recommandé en cloud)."),
    strict_cloud: bool = typer.Option(True, "--strict-cloud/--no-strict-cloud", help="Mode Cloud Strict : n'envoie pas les preuves brutes ni les domaines DNS à une IA en ligne."),
    no_hardening: bool = typer.Option(False, "--no-hardening", help="Désactive les sondes de durcissement système (SSH, pare-feu, sysctl, etc.)."),
    no_containers: bool = typer.Option(False, "--no-containers", help="Désactive l'audit Docker/Podman (dont bypass UFW) et Flatpak/Snap."),
    no_hygiene: bool = typer.Option(False, "--no-hygiene", help="Désactive l'analyse hygiène poste/dev (clés SSH, secrets, persistance, SUID)."),
    no_packages: bool = typer.Option(False, "--no-packages", help="Désactive l'audit des paquets logiciels (APT/DNF)."),
    no_cve: bool = typer.Option(False, "--no-cve", help="Désactive la consultation CVE OSV.dev."),
    no_network: bool = typer.Option(False, "--no-network", help="Désactive l'analyse réseau entrant/sortant."),
    deep_scan: bool = typer.Option(
        False,
        "--deep",
        "--deep-scan",
        help="Audit approfondi : 100 % des paquets sur OSV.dev, intégrité dpkg/rpm, failles CPU, firmware fwupd, fichiers world-writable & SUID/SGID élargi.",
    ),
    show_commands: bool = typer.Option(
        False,
        "--show-commands",
        help="Affiche le journal complet de toutes les commandes exécutées à la fin de l'audit.",
    ),
    network_capture: int = typer.Option(
        0,
        "--network-capture",
        min=0,
        max=60,
        help="Durée (en secondes) d'écoute réseau entrant/sortant pour détecter des fuites en clair.",
    ),
    export_md: Optional[Path] = typer.Option(None, "--export-md", help="Exporte le rapport au format Markdown."),
    output_script: Optional[Path] = typer.Option(None, "--output-script", help="Génère un script Bash (.sh) pour tous les problèmes actifs (lecture seule)."),
    interactive_script: bool = typer.Option(False, "--interactive-script", help="Sélectionner interactivement les problèmes pour générer un script Bash après l'audit."),
    lang_code: Optional[str] = typer.Option(None, "--lang", help="Langue (en, fr, es, de). Par défaut : langue du système."),
    accept_risk: bool = typer.Option(False, "--accept-risk", help="Confirme l'avertissement sans invite interactive."),
) -> None:
    """Lance un audit complet de sécurité sur le PC local ou un serveur distant."""
    active_lang = set_active_language(lang_code, persist=False) if lang_code else get_active_language()
    console.print(Panel(t("audit_risk_warning", lang=active_lang), title=t("scan_risk_title", lang=active_lang), border_style="yellow"))
    if not accept_risk:
        if not Confirm.ask("Avez-vous pris conscience de ces risques et souhaitez-vous lancer l'audit ?", default=False):
            console.print("[dim]Audit annulé.[/dim]")
            raise typer.Exit(code=0)

    target = _build_target(
        ssh,
        ssh_port,
        ssh_key,
        ssh_password,
        use_sudo,
        sudo_password=sudo_password,
        ask_ssh_pass=ask_ssh_pass,
        ask_sudo_pass=ask_sudo_pass,
    )
    ai_config = _resolve_cli_ai_config(
        ai_provider=ai_provider,
        ai_model=ai_model,
        ai_url=ai_url,
        ai_key=ai_key,
        no_scrub=no_scrub,
        active_lang=active_lang,
        ai_auth_header=ai_auth_header,
        ai_auth_scheme=ai_auth_scheme,
        strict_cloud=strict_cloud,
    )
    options = AuditOptions(
        include_hardening=not no_hardening,
        include_containers=not no_containers,
        include_hygiene=not no_hygiene,
        include_packages=not no_packages,
        include_cve_lookup=not no_cve,
        include_network=not no_network,
        deep_scan=deep_scan,
        network_capture_seconds=network_capture,
        ask_ai=ai_config.provider != AIProviderType.NONE,
        risk_acknowledged=True,
    )

    try:
        with console.status("[bold cyan]Audit en cours...[/bold cyan]") as status:
            def _progress(msg: str, pct: int) -> None:
                status.update(f"[bold cyan][{pct}%][/bold cyan] {msg}")

            report = run_full_audit(target, ai_config, options, progress_callback=_progress)
    except (SudoAuthError, ValueError) as exc:
        console.print(f"[bold red]Erreur :[/bold red] {exc}")
        raise typer.Exit(code=1) from exc

    _render_report_summary(report)
    if show_commands:
        _render_command_log(report)

    if export_md:
        export_md.write_text(export_report_markdown(report), encoding="utf-8")
        console.print(f"[green]Rapport Markdown exporté :[/green] {export_md}")

    if interactive_script:
        _interactive_script_flow(report, ai_config, output=output_script)
    elif output_script:
        active_ids = [f.id for f in report.findings if not f.is_known]
        record = generate_remediation_script(
            report,
            active_ids,
            ai_config=ai_config,
            use_ai=ai_config.provider != AIProviderType.NONE,
            output_path=output_script,
        )
        console.print(
            f"[green]Script Bash de correction généré (non exécuté) :[/green] {record.script_path}\n"
            f"[dim]Simulation par défaut : bash {record.script_path} | Application : sudo bash {record.script_path} --apply (ou --exec)[/dim]"
        )


@app.command()
def show(
    report_ref: str = typer.Argument("latest", help="ID du rapport, chemin audit-*.json ou 'latest' (dernier rapport)."),
    severity: str = typer.Option("all", "--severity", help="Filtrer les failles : all, critical, high, medium, low, info, known."),
    search: str = typer.Option("", "--search", "-s", help="Rechercher un mot-clé dans les failles."),
    details: bool = typer.Option(False, "--details", "-d", help="Afficher les détails techniques, preuves et commandes."),
    cves: bool = typer.Option(False, "--cves", help="Afficher le tableau détaillé des CVE."),
    network_section: bool = typer.Option(False, "--network", help="Afficher l'analyse réseau complète (ports, connexions, DNS, fuites)."),
    hardware: bool = typer.Option(False, "--hardware", help="Afficher les caractéristiques matérielles capturées."),
    commands: bool = typer.Option(False, "--commands", help="Afficher le journal des commandes exécutées pendant l'audit."),
    all_sections: bool = typer.Option(False, "--all", "-a", help="Afficher toutes les sections (détails, CVE, réseau, matériel, journal des commandes)."),
    export_md: Optional[Path] = typer.Option(None, "--export-md", help="Exporter ce rapport au format Markdown."),
) -> None:
    """Consulte un rapport d'audit sauvegardé (failles filtrées, CVE, réseau, matériel, journal, export Markdown)."""
    try:
        report = load_report(report_ref)
    except FileNotFoundError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=1) from exc

    _render_report_summary(
        report,
        severity_filter=severity,
        search_query=search,
        show_details=details or all_sections,
    )
    if cves or all_sections:
        _render_cves_table(report)
    if (network_section or all_sections) and report.network:
        _render_network_details(report.network, report.target_label)
    if (hardware or all_sections) and report.hardware:
        _render_hardware_details(report.hardware, report.target_label)
    if commands or all_sections:
        _render_command_log(report)
    if export_md:
        export_md.write_text(export_report_markdown(report), encoding="utf-8")
        console.print(f"[green]Rapport Markdown exporté :[/green] {export_md}")


@app.command()
def log(
    report_ref: str = typer.Argument("latest", help="ID du rapport, chemin audit-*.json ou 'latest'."),
    phase: str = typer.Option("", "--phase", "-p", help="Filtrer par phase (os_detect, hardware, hardening, containers, hygiene, packages, network)."),
    status: str = typer.Option("all", "--status", help="Filtrer par statut : all, ok, empty, denied, error, timeout, api."),
    search: str = typer.Option("", "--search", "-s", help="Rechercher un mot-clé dans les commandes."),
    as_json: bool = typer.Option(False, "--json", help="Sortir le journal des commandes au format JSON."),
) -> None:
    """Affiche le journal transparent de toutes les commandes et sondes lancées pendant un audit."""
    try:
        report = load_report(report_ref)
    except FileNotFoundError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=1) from exc

    if as_json:
        p_norm = phase.strip().lower()
        s_norm = status.strip().lower()
        q_norm = search.strip().lower()
        items = []
        for e in report.command_log:
            if p_norm and e.phase.lower() != p_norm:
                continue
            if s_norm and s_norm != "all":
                if s_norm == "api" and e.kind != "api":
                    continue
                if s_norm != "api" and e.status.lower() != s_norm:
                    continue
            if q_norm and q_norm not in f"{e.phase} {e.kind} {e.command} {e.note}".lower():
                continue
            items.append(e.model_dump())
        typer.echo(json.dumps(items, ensure_ascii=False, indent=2))
        return

    _render_command_log(report, phase_filter=phase, status_filter=status, search_query=search)


@app.command()
def network(
    duration: int = typer.Option(10, "--duration", min=0, max=60, help="Durée d'analyse trafic en secondes."),
    ssh: Optional[str] = typer.Option(None, "--ssh", help="Serveur distant user@host."),
    ssh_port: int = typer.Option(22, "--ssh-port"),
    ssh_key: Optional[str] = typer.Option(None, "--ssh-key"),
    ssh_password: Optional[str] = typer.Option(None, "--ssh-password", help="Mot de passe SSH."),
    ask_ssh_pass: bool = typer.Option(False, "--ask-ssh-pass", help="Demander le mot de passe SSH de façon masquée."),
    use_sudo: bool = typer.Option(False, "--sudo", help="Recommandé pour l'inspection tcpdump des paquets en clair."),
    sudo_password: Optional[str] = typer.Option(None, "--sudo-password", help="Mot de passe sudo."),
    ask_sudo_pass: bool = typer.Option(False, "--ask-sudo-pass", help="Demander le mot de passe sudo de façon masquée."),
) -> None:
    """Analyse dédiée du trafic réseau entrant/sortant, ports en écoute, DNS et fuites en clair."""
    target = _build_target(
        ssh,
        ssh_port,
        ssh_key,
        ssh_password,
        use_sudo,
        sudo_password=sudo_password,
        ask_ssh_pass=ask_ssh_pass,
        ask_sudo_pass=ask_sudo_pass,
    )
    try:
        with console.status(f"[bold blue]Analyse réseau ({duration}s) sur {target.label}...[/bold blue]"):
            with create_executor(target) as executor:
                verify_sudo_access(executor, target)
                net_res, findings = collect_network_audit(executor, capture_seconds=duration)
    except SudoAuthError as exc:
        console.print(f"[bold red]Erreur :[/bold red] {exc}")
        raise typer.Exit(code=1) from exc

    _render_network_details(net_res, target.label)
    _ = findings


@app.command()
def script(
    report_ref: str = typer.Argument("latest", help="ID du rapport, chemin audit-*.json ou 'latest'."),
    finding: Optional[list[str]] = typer.Option(None, "--finding", "-f", help="ID de problème à inclure (répétable)."),
    all_active: bool = typer.Option(False, "--all", help="Inclure tous les problèmes actifs (hors CONNU)."),
    output: Optional[Path] = typer.Option(None, "--output", "-o", help="Chemin du fichier .sh à créer."),
    ai_provider: Optional[AIProviderType] = typer.Option(None, "--ai-provider"),
    ai_model: Optional[str] = typer.Option(None, "--ai-model"),
    ai_url: Optional[str] = typer.Option(None, "--ai-url"),
    ai_key: Optional[str] = typer.Option(None, "--ai-key"),
    ai_auth_header: Optional[str] = typer.Option(None, "--ai-auth-header"),
    ai_auth_scheme: Optional[str] = typer.Option(None, "--ai-auth-scheme"),
    no_ai: bool = typer.Option(False, "--no-ai", help="Utiliser uniquement les modèles intégrés sans appeler l'IA."),
    no_scrub: bool = typer.Option(False, "--no-scrub", help="Désactive l'anonymisation pour une IA locale."),
    strict_cloud: bool = typer.Option(True, "--strict-cloud/--no-strict-cloud"),
    lang_code: Optional[str] = typer.Option(None, "--lang", help="Langue (en, fr, es, de)."),
    print_stdout: bool = typer.Option(False, "--stdout", help="Afficher le script généré sur la sortie standard."),
) -> None:
    """Génère un script Bash (.sh) commenté pour corriger des problèmes détectés (Sentinux ne modifie rien)."""
    try:
        report = load_report(report_ref)
    except FileNotFoundError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=1) from exc

    active_lang = set_active_language(lang_code, persist=False) if lang_code else get_active_language()
    ai_config = _resolve_cli_ai_config(
        ai_provider=ai_provider,
        ai_model=ai_model,
        ai_url=ai_url,
        ai_key=ai_key,
        no_scrub=no_scrub,
        active_lang=active_lang,
        ai_auth_header=ai_auth_header,
        ai_auth_scheme=ai_auth_scheme,
        strict_cloud=strict_cloud,
    )
    use_ai = (not no_ai) and ai_config.provider != AIProviderType.NONE

    if finding or all_active:
        ids = list(finding or []) if finding else [f.id for f in report.findings if not f.is_known]
        record = generate_remediation_script(
            report,
            ids,
            ai_config=ai_config,
            use_ai=use_ai,
            output_path=output,
        )
        if print_stdout:
            typer.echo(record.script_content)
        else:
            console.print(
                f"[green]Script généré (lecture seule) :[/green] {record.script_path}\n"
                f"  Simulation par défaut : [bold]bash {record.script_path}[/bold]\n"
                f"  Application réelle    : [bold]sudo bash {record.script_path} --apply[/bold] [dim](ou --exec)[/dim]"
            )
    else:
        _interactive_script_flow(report, ai_config, output=output, use_ai=use_ai)


@app.command()
def scripts() -> None:
    """Liste les scripts Bash de correction générés précédemment."""
    saved = list_generated_scripts()
    if not saved:
        console.print("[dim]Aucun script généré. Utilisez `sentinux script <REPORT_ID>`.[/dim]")
        return
    t_tbl = Table(title="Scripts de correction générés (lecture seule)")
    t_tbl.add_column("ID", no_wrap=True)
    t_tbl.add_column("Date")
    t_tbl.add_column("Cible")
    t_tbl.add_column("Source IA")
    t_tbl.add_column("Fichier")
    for s in saved[:20]:
        t_tbl.add_row(s.script_id, s.created_at[:19], s.target_label, s.ai_provider, s.script_path)
    console.print(t_tbl)


@app.command("script-show")
def script_show(
    script_ref: str = typer.Argument("latest", help="ID du script (ex. script-...) ou 'latest'."),
    save: Optional[Path] = typer.Option(None, "--save", "-o", help="Copier le script vers un autre chemin (.sh, chmod 700)."),
) -> None:
    """Affiche le contenu d'un script de correction généré (et permet de le copier ailleurs)."""
    try:
        record = load_generated_script(script_ref)
    except FileNotFoundError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=1) from exc

    if save:
        save.parent.mkdir(parents=True, exist_ok=True)
        save.write_text(record.script_content, encoding="utf-8")
        try:
            os.chmod(save, 0o700)
        except OSError:
            pass
        console.print(f"[green]Script copié vers :[/green] {save}")
    else:
        typer.echo(record.script_content)


@app.command("key-set")
def key_set(
    provider: AIProviderType = typer.Argument(..., help="Fournisseur IA (openai, anthropic, gemini, mistral, openrouter, custom)."),
) -> None:
    """Enregistre une clé API en toute sécurité (saisie masquée, chiffrée localement, jamais réaffichée)."""
    if provider == AIProviderType.NONE:
        console.print("[red]Fournisseur invalide.[/red]")
        raise typer.Exit(code=1)
    secret = Prompt.ask(f"Clé API pour {provider.value} (saisie masquée)", password=True).strip()
    if not secret:
        console.print("[yellow]Aucune clé saisie. Annulé.[/yellow]")
        raise typer.Exit(code=1)
    backend = store_api_key(provider.value, secret)
    backend_label = "Trousseau système (libsecret)" if backend == "keyring" else "Coffre local chiffré AES-256-GCM (chmod 600)"
    console.print(f"[green]Clé enregistrée en toute sécurité pour {provider.value}[/green] — stockage : {backend_label}.")


@app.command("key-status")
def key_status() -> None:
    """Affiche quels fournisseurs ont une clé enregistrée (sans jamais afficher les clés)."""
    items = list_stored_providers()
    if not items:
        console.print("[dim]Aucune clé API enregistrée dans le coffre sécurisé.[/dim]")
        return
    t_tbl = Table(title="Clés API sécurisées (valeurs jamais exposées)", box=box.SIMPLE_HEAD)
    t_tbl.add_column("Fournisseur")
    t_tbl.add_column("Stockage chiffré")
    for prov, backend in items:
        label = "Trousseau système (libsecret)" if backend == "keyring" else "Coffre local AES-256-GCM (0600)"
        t_tbl.add_row(prov, f"[green]{label}[/green]")
    console.print(t_tbl)


@app.command("key-delete")
def key_delete(
    provider: AIProviderType = typer.Argument(..., help="Fournisseur IA dont la clé enregistrée doit être supprimée."),
) -> None:
    """Supprime la clé API enregistrée pour un fournisseur."""
    removed = delete_api_key(provider.value)
    if removed:
        console.print(f"[green]Clé API supprimée pour {provider.value}.[/green]")
    else:
        console.print(f"[yellow]Aucune clé enregistrée pour {provider.value}.[/yellow]")


@app.command()
def providers(
    ollama_url: str = typer.Option("http://127.0.0.1:11434", "--ollama-url"),
    provider: Optional[AIProviderType] = typer.Option(None, "--provider", help="Lister les modèles disponibles pour ce fournisseur."),
    test_provider: Optional[AIProviderType] = typer.Option(None, "--test", help="Tester la connexion vers ce fournisseur."),
    ai_model: Optional[str] = typer.Option(None, "--ai-model"),
    ai_url: Optional[str] = typer.Option(None, "--ai-url"),
    ai_key: Optional[str] = typer.Option(None, "--ai-key"),
    ai_auth_header: Optional[str] = typer.Option(None, "--ai-auth-header"),
    ai_auth_scheme: Optional[str] = typer.Option(None, "--ai-auth-scheme"),
) -> None:
    """Détecte les modèles disponibles (Ollama local ou API avec clé) et teste la connexion IA."""
    if provider:
        cfg = load_default_ai_config(
            provider=provider,
            model=ai_model,
            base_url=ai_url,
            api_key=ai_key,
            auth_header_name=ai_auth_header,
            auth_scheme=ai_auth_scheme,
        )
        models, msg = list_available_models(cfg)
        console.print(f"[{'green' if models else 'yellow'}]{msg}[/{'green' if models else 'yellow'}]")
        for idx, m in enumerate(models[:40]):
            badge = " [bold green](dernier sorti)[/bold green]" if idx == 0 else ""
            console.print(f"  • {m}{badge}")
        if len(models) > 40:
            console.print(f"  [dim]... et {len(models) - 40} autre(s)[/dim]")
    else:
        models = list_ollama_models(ollama_url)
        if models:
            console.print(f"[green]Ollama détecté ({ollama_url}) — modèles locaux :[/green] {', '.join(models)}")
        else:
            console.print(f"[yellow]Aucun serveur Ollama joignable sur {ollama_url}.[/yellow]")

    if test_provider:
        cfg = load_default_ai_config(
            provider=test_provider,
            model=ai_model,
            base_url=ai_url,
            api_key=ai_key,
            auth_header_name=ai_auth_header,
            auth_scheme=ai_auth_scheme,
        )
        if not ai_model and test_provider != AIProviderType.NONE:
            cfg.model = resolve_default_or_latest_model(cfg)
        ok, msg = test_ai_connection(cfg)
        console.print(f"[{'green' if ok else 'red'}]{msg}[/{'green' if ok else 'red'}]")


@app.command()
def ack(
    report_ref: str = typer.Argument(..., help="ID du rapport, chemin audit-*.json ou 'latest'."),
    finding_id: str = typer.Argument(..., help="Identifiant de la faille/observation à valider (ex. service-avahi-daemon-service)."),
    reason: str = typer.Option("", "--reason", "-r", help="Justification (pourquoi cette observation est connue/acceptée)."),
    all_targets: bool = typer.Option(False, "--all-targets", help="Appliquer le statut 'connu' à toutes les machines analysées."),
) -> None:
    """Valide une faille/observation comme 'connu' (non critique) pour ce rapport et les analyses futures."""
    try:
        report, rule = acknowledge_report_finding(
            report_ref,
            finding_id,
            reason=reason,
            scope_all_targets=all_targets,
        )
    except (FileNotFoundError, KeyError) as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=1) from exc

    console.print(
        f"[bold green]Validé comme CONNU :[/bold green] {rule.title} (`{rule.finding_id}`)\n"
        f"  Cible : {rule.target_label} | Sévérité d'origine : {rule.original_severity.value.upper()}\n"
        f"  Motif : {rule.reason or '(aucun)'}\n"
        f"  Nouveau score du rapport {report.report_id} : [bold]{report.security_score}/100 ({report.risk_grade})[/bold]"
    )


@app.command("reset-known")
def reset_known_cmd(
    finding_id: str = typer.Argument(..., help="Identifiant de la faille connue à réinitialiser."),
    target: str = typer.Option("local", "--target", "-t", help="Cible associée (ex. local, ssh://user@host:22 ou *)."),
    report_ref: Optional[str] = typer.Option(None, "--report", help="Optionnel : ID d'un rapport (ou 'latest') à mettre à jour immédiatement."),
    reason: str = typer.Option("", "--reason", "-r", help="Motif de la réinitialisation pour l'historique."),
) -> None:
    """Réinitialise une faille connue afin qu'elle soit retraitée normalement dès la prochaine analyse."""
    try:
        removed, updated = reset_report_finding(
            finding_id,
            target_label=target,
            report_id_or_path=report_ref,
            reason=reason,
        )
    except FileNotFoundError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=1) from exc

    if not removed:
        console.print(f"[yellow]Aucune règle active 'connu' trouvée pour {finding_id} (cible={target}).[/yellow]")
        raise typer.Exit(code=1)

    console.print(
        f"[bold cyan]Faille réinitialisée :[/bold cyan] `{finding_id}` (cible={target}) sera retraitée normalement."
    )
    if updated:
        console.print(
            f"  Rapport {updated.report_id} mis à jour : score [bold]{updated.security_score}/100 ({updated.risk_grade})[/bold]"
        )


@app.command()
def known(
    history: bool = typer.Option(False, "--history", "-H", help="Afficher aussi l'historique complet des validations/réinitialisations."),
) -> None:
    """Liste les failles validées comme 'connues' et leur historique."""
    store = load_known_store()
    if store.active:
        tbl = Table(title=f"Failles actuellement marquées CONNU ({len(store.active)})", box=box.ROUNDED)
        tbl.add_column("Cible")
        tbl.add_column("ID", no_wrap=True)
        tbl.add_column("Origine")
        tbl.add_column("Titre")
        tbl.add_column("Motif")
        tbl.add_column("Date")
        for r in store.active:
            tbl.add_row(
                r.target_label,
                r.finding_id,
                r.original_severity.value.upper(),
                r.title,
                r.reason or "-",
                r.acknowledged_at[:19],
            )
        console.print(tbl)
    else:
        console.print("[dim]Aucune faille actuellement marquée comme connue.[/dim]")

    if history or not store.active:
        if store.history:
            ht = Table(title=f"Historique des failles traitées ({len(store.history)})", box=box.SIMPLE_HEAD)
            ht.add_column("Date")
            ht.add_column("Action")
            ht.add_column("Cible")
            ht.add_column("ID", no_wrap=True)
            ht.add_column("Origine")
            ht.add_column("Motif")
            for ev in store.history[:40]:
                act = "[green]VALIDÉ[/green]" if ev.action == "acknowledged" else "[yellow]RÉINITIALISÉ[/yellow]"
                ht.add_row(
                    ev.timestamp[:19],
                    act,
                    ev.target_label,
                    ev.finding_id,
                    ev.original_severity.value.upper(),
                    ev.reason or "-",
                )
            console.print(ht)
        elif history:
            console.print("[dim]Historique vide.[/dim]")


@app.command()
def reports() -> None:
    """Liste les rapports d'audit sauvegardés localement."""
    saved = list_saved_reports()
    if not saved:
        console.print("[dim]Aucun rapport sauvegardé. Lancez `sentinux audit`.[/dim]")
        return
    tbl = Table(title="Rapports sauvegardés")
    tbl.add_column("ID", no_wrap=True)
    tbl.add_column("Date")
    tbl.add_column("Mode")
    tbl.add_column("Cible")
    tbl.add_column("OS")
    tbl.add_column("Score")
    tbl.add_column("Problèmes")
    for r in saved[:20]:
        tbl.add_row(
            r.report_id,
            r.created_at[:19],
            "[magenta]Deep[/magenta]" if r.deep_scan else "[dim]Std[/dim]",
            r.target_label,
            r.os_info.distro_name,
            f"{r.security_score}/100 ({r.risk_grade})",
            str(len(r.findings)),
        )
    console.print(tbl)


@app.command("privacy-check")
def privacy_check(
    report_ref: str = typer.Argument("latest", help="ID du rapport, chemin audit-*.json ou 'latest'."),
    ai_provider: AIProviderType = typer.Option(
        AIProviderType.OPENAI, "--ai-provider", help="Simule l'envoi vers ce fournisseur (ex. openai, gemini, ollama)."
    ),
    strict_cloud: bool = typer.Option(True, "--strict-cloud/--no-strict-cloud"),
    no_scrub: bool = typer.Option(False, "--no-scrub", help="Simule sans anonymisation préalable (la vérification fail-closed reste active)."),
) -> None:
    """Affiche exactement ce qui serait envoyé à l'IA (et les secrets masqués) avant tout envoi."""
    try:
        report = load_report(report_ref)
    except FileNotFoundError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=1) from exc

    cfg = load_default_ai_config(
        provider=ai_provider,
        privacy_scrub=not no_scrub,
        strict_cloud_mode=strict_cloud,
    )
    scrub_rep = preview_ai_payload(report, cfg)

    cats = ", ".join(f"{k}={v}" for k, v in scrub_rep.redactions_by_category.items()) or "aucun"
    status = f"[bold red]BLOQUÉ ({scrub_rep.block_reason})[/bold red]" if scrub_rep.blocked else "[bold green]SÛR (aucun secret résiduel)[/bold green]"
    console.print(
        Panel(
            f"Fournisseur simulé : [bold]{ai_provider.value}[/bold] (scrub={not no_scrub}, strict_cloud={strict_cloud})\n"
            f"Éléments masqués : [bold]{scrub_rep.total_redactions}[/bold] ({cats})\n"
            f"Vérification fail-closed : {status}",
            title="Inspecteur de Confidentialité IA",
            border_style="green" if not scrub_rep.blocked else "red",
        )
    )
    console.print(scrub_rep.scrubbed_text)


@app.command()
def sysinfo(
    ssh: Optional[str] = typer.Option(None, "--ssh", help="Serveur distant user@host."),
    ssh_port: int = typer.Option(22, "--ssh-port"),
    ssh_key: Optional[str] = typer.Option(None, "--ssh-key"),
    ssh_password: Optional[str] = typer.Option(None, "--ssh-password", help="Mot de passe SSH."),
    ask_ssh_pass: bool = typer.Option(False, "--ask-ssh-pass", help="Demander le mot de passe SSH de façon masquée."),
    use_sudo: bool = typer.Option(False, "--sudo", help="Utiliser sudo pour les caractéristiques RAM détaillées (dmidecode)."),
    sudo_password: Optional[str] = typer.Option(None, "--sudo-password", help="Mot de passe sudo."),
    ask_sudo_pass: bool = typer.Option(False, "--ask-sudo-pass", help="Demander le mot de passe sudo de façon masquée."),
    as_json: bool = typer.Option(False, "--json", help="Sortir les caractéristiques matérielles au format JSON."),
) -> None:
    """Affiche toutes les caractéristiques matérielles du PC local ou d'un serveur distant (BIOS, CPU, RAM, disques, montages, GPU, réseau, batterie)."""
    target = _build_target(
        ssh,
        ssh_port,
        ssh_key,
        ssh_password,
        use_sudo,
        sudo_password=sudo_password,
        ask_ssh_pass=ask_ssh_pass,
        ask_sudo_pass=ask_sudo_pass,
    )
    try:
        if as_json:
            with create_executor(target) as executor:
                verify_sudo_access(executor, target)
                hw = collect_hardware_info(executor)
            typer.echo(hw.model_dump_json(indent=2))
            return

        with console.status(f"[bold cyan]Collecte matériel sur {target.label}...[/bold cyan]"):
            with create_executor(target) as executor:
                verify_sudo_access(executor, target)
                hw = collect_hardware_info(executor)
    except SudoAuthError as exc:
        console.print(f"[bold red]Erreur :[/bold red] {exc}")
        raise typer.Exit(code=1) from exc

    _render_hardware_details(hw, target.label)


@app.command()
def diff(
    current_ref: str = typer.Argument("latest", help="Rapport récent (ID, chemin ou 'latest')."),
    previous_ref: Optional[str] = typer.Argument(None, help="Rapport de référence précédent (par défaut : l'audit précédent sur la même cible)."),
) -> None:
    """Compare un rapport d'audit avec l'audit précédent (nouvelles failles, résolues, ports, CVE, score)."""
    try:
        current = load_report(current_ref)
    except FileNotFoundError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=1) from exc

    if previous_ref:
        try:
            previous = load_report(previous_ref)
        except FileNotFoundError as exc:
            console.print(f"[red]{exc}[/red]")
            raise typer.Exit(code=1) from exc
    else:
        previous = find_previous_report(current.target_label, exclude_report_id=current.report_id)
        if previous is None:
            console.print(
                f"[yellow]Aucun rapport précédent trouvé pour la cible '{current.target_label}' afin de calculer un diff.[/yellow]"
            )
            raise typer.Exit(code=0)

    computed = compute_audit_diff(current, previous)
    _render_diff_panel(computed)


@app.command("watch-run")
def watch_run(
    force_notify: bool = typer.Option(False, "--force-notify", help="Envoyer une notification bureau même sans régression."),
    deep_scan: bool = typer.Option(False, "--deep", "--deep-scan", help="Exécuter le watch-run en mode audit approfondi (Deep Scan)."),
) -> None:
    """Exécute un audit en lecture seule, calcule le diff et notifie le bureau en cas de régression."""
    report, notified, msg = run_scheduled_watch_audit(force_notify=force_notify, deep_scan=deep_scan)
    console.print(
        f"[bold cyan]Sentinux watch-run terminé[/bold cyan] — Score : [bold]{report.security_score}/100 ({report.risk_grade})[/bold] "
        f"(rapport {report.report_id})"
    )
    if report.diff:
        _render_diff_panel(report.diff)
    console.print(f"[{'green' if notified else 'dim'}]{msg}[/{'green' if notified else 'dim'}]")


@schedule_app.command("status")
def schedule_status_cmd() -> None:
    """Affiche l'état de la surveillance planifiée (systemd --user) et des notifications bureau."""
    st = get_schedule_status()
    active_txt = "[bold green]ACTIF (systemd --user)[/bold green]" if st["systemd_active"] else (
        "[yellow]Configuré (timer inactif)[/yellow]" if st["enabled"] else "[dim]Désactivé[/dim]"
    )
    tray_txt = (
        "[bold green]ACTIVE (barre supérieure)[/bold green]"
        if st.get("tray_running")
        else ("[yellow]Configurée (en attente)[/yellow]" if st.get("tray_icon") and st.get("enabled") else "[dim]Désactivée[/dim]")
    )
    lines = [
        f"[bold]État :[/bold] {active_txt}   |   [bold]Icône barre :[/bold] {tray_txt}",
        f"[bold]Fréquence :[/bold] {st['cadence']}   |   [bold]Prochaine exécution :[/bold] {st['next_trigger'] or '-'}",
        f"[bold]Notifications bureau :[/bold] {'Activées' if st['notify_desktop'] else 'Désactivées'} "
        f"({'régressions uniquement' if st['notify_only_regressions'] else 'toujours notifier'})",
        f"[bold]Dernière exécution :[/bold] {str(st['last_run_at'] or '-')[:19]}   |   [bold]Rapport :[/bold] {st['last_report_id'] or '-'}",
    ]
    if st.get("tray_hint"):
        lines.append(f"[dim]{st['tray_hint']}[/dim]")
    if st["last_status"]:
        lines.append(f"[bold]Dernier résultat :[/bold] {st['last_status']}")
    console.print(Panel("\n".join(lines), title="Surveillance Planifiée Sentinux", border_style="cyan"))


@schedule_app.command("enable")
def schedule_enable_cmd(
    cadence: str = typer.Option("daily", "--cadence", "-c", help="Fréquence : hourly, daily, weekly ou expression OnCalendar systemd."),
    notify: bool = typer.Option(True, "--notify/--no-notify", help="Activer les notifications natives sur le bureau (Ubuntu/Debian/Fedora)."),
    only_regressions: bool = typer.Option(True, "--only-regressions/--always-notify", help="Notifier uniquement en cas de régression (recommandé)."),
    tray: bool = typer.Option(True, "--tray/--no-tray", help="Afficher l'icône de suivi dans la barre supérieure du bureau (StatusNotifierItem)."),
) -> None:
    """Active la surveillance planifiée légère via un timer systemd --user et l'icône de barre supérieure."""
    cfg: ScheduleConfig = load_schedule_config()
    cfg.cadence = cadence
    cfg.notify_desktop = notify
    cfg.notify_only_regressions = only_regressions
    cfg.tray_icon = tray
    ok, msg = enable_schedule(cfg)
    console.print(f"[{'green' if ok else 'yellow'}]{msg}[/{'green' if ok else 'yellow'}]")
    if not ok:
        raise typer.Exit(code=1)


@schedule_app.command("disable")
def schedule_disable_cmd() -> None:
    """Désactive la surveillance planifiée systemd --user."""
    ok, msg = disable_schedule()
    console.print(f"[{'green' if ok else 'yellow'}]{msg}[/{'green' if ok else 'yellow'}]")


@schedule_app.command("test-notify")
def schedule_test_notify_cmd() -> None:
    """Envoie une notification bureau de test (notify-send / D-Bus org.freedesktop.Notifications)."""
    ok, msg = send_desktop_notification(
        "Sentinux — Test de notification",
        "Les notifications de surveillance sécurité fonctionnent correctement sur ce bureau Linux.",
        urgency="normal",
    )
    console.print(f"[{'green' if ok else 'red'}]{msg}[/{'green' if ok else 'red'}]")
    if not ok:
        raise typer.Exit(code=1)


@app.command()
def tray(
    status: bool = typer.Option(False, "--status", help="Afficher l'état de l'icône de barre et la compatibilité du bureau."),
    enable: bool = typer.Option(False, "--enable", help="Activer et démarrer l'icône en arrière-plan (autostart + systemd --user)."),
    stop: bool = typer.Option(False, "--stop", help="Arrêter et désactiver l'icône de barre supérieure."),
) -> None:
    """Lance ou gère l'icône Sentinux dans la barre supérieure (Ubuntu, KDE, XFCE, Fedora/Debian GNOME + AppIndicator)."""
    from sentinux.tray import detect_tray_environment, run_tray_app

    if status:
        env = detect_tray_environment()
        console.print(
            Panel(
                f"[bold]Environnement bureau :[/bold] {env['desktop']}\n"
                f"[bold]Hôte StatusNotifierWatcher :[/bold] {'[green]Détecté[/green]' if env['watcher_active'] else '[yellow]Non détecté[/yellow]'}\n"
                f"[bold]Icône Sentinux active :[/bold] {'[bold green]OUI[/bold green]' if env['tray_running'] else '[dim]Non[/dim]'}\n"
                f"[dim]{env['hint']}[/dim]",
                title="Icône barre supérieure Sentinux (StatusNotifierItem)",
                border_style="cyan",
            )
        )
        return

    if enable:
        ok, msg = enable_tray_icon()
        console.print(f"[{'green' if ok else 'yellow'}]{msg}[/{'green' if ok else 'yellow'}]")
        if not ok:
            raise typer.Exit(code=1)
        return

    if stop:
        ok, msg = disable_tray_icon()
        console.print(f"[{'green' if ok else 'yellow'}]{msg}[/{'green' if ok else 'yellow'}]")
        return

    code = run_tray_app()
    if code != 0:
        raise typer.Exit(code=code)


@app.command()
def gui(
    page: Optional[str] = typer.Option(
        None,
        "--page",
        help="Ouvrir directement un onglet précis (dashboard, hardware, scan, findings, network, cves, log, known, monitoring, privacy).",
    ),
) -> None:
    """Lance l'application bureau native Linux (GTK 4 — Ubuntu, Debian, Fedora)."""
    from sentinux.gui import launch_gui

    code = launch_gui(initial_page=page)
    if code != 0:
        raise typer.Exit(code=code)


if __name__ == "__main__":
    app()
