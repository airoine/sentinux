"""Lightweight continuous monitoring (systemd --user timer) and native Linux desktop notifications.

Works uniformly on Ubuntu, Debian, and Fedora desktops & servers without any always-on daemon:
- User systemd units live strictly in ~/.config/systemd/user/ (zero root required).
- Desktop notifications use `notify-send` (libnotify) with automatic D-Bus `gdbus` fallback
  (`org.freedesktop.Notifications`), compatible with GNOME, KDE, XFCE, and Wayland/X11.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

from sentinux.config import get_data_dir
from sentinux.models import AuditReport, ScheduleConfig

UNIT_BASE = "sentinux-watch"
SERVICE_NAME = f"{UNIT_BASE}.service"
TIMER_NAME = f"{UNIT_BASE}.timer"

CADENCE_MAP: dict[str, str] = {
    "hourly": "hourly",
    "daily": "daily",
    "weekly": "weekly",
}


def get_schedule_config_file() -> Path:
    return get_data_dir() / "schedule.json"


def get_systemd_user_dir() -> Path:
    xdg_cfg = os.getenv("XDG_CONFIG_HOME")
    base = Path(xdg_cfg) if xdg_cfg else Path.home() / ".config"
    return base / "systemd" / "user"


def load_schedule_config() -> ScheduleConfig:
    path = get_schedule_config_file()
    if not path.exists():
        return ScheduleConfig()
    try:
        return ScheduleConfig.model_validate_json(path.read_text(encoding="utf-8"))
    except Exception:
        return ScheduleConfig()


def save_schedule_config(cfg: ScheduleConfig) -> Path:
    path = get_schedule_config_file()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(cfg.model_dump_json(indent=2), encoding="utf-8")
    return path


def resolve_sentinux_exec() -> str:
    """Resolve the best executable command for the systemd --user ExecStart line."""
    for candidate in ("/usr/bin/sentinux", "/usr/local/bin/sentinux"):
        if Path(candidate).is_file() and os.access(candidate, os.X_OK):
            return candidate
    found = shutil.which("sentinux")
    if found:
        return found
    return f"{sys.executable} -m sentinux.cli"


def build_systemd_units(cadence: str = "daily", *, exec_cmd: str | None = None) -> tuple[str, str]:
    """Build systemd --user `.service` and `.timer` unit contents (Ubuntu/Debian/Fedora compatible)."""
    cmd = exec_cmd or resolve_sentinux_exec()
    on_calendar = CADENCE_MAP.get(cadence.strip().lower(), cadence.strip() or "daily")
    data_dir_env = os.getenv("SENTINUX_DATA_DIR")
    env_line = f'Environment="SENTINUX_DATA_DIR={data_dir_env}"\n' if data_dir_env else ""

    service_text = (
        "[Unit]\n"
        "Description=Sentinux lightweight security audit & baseline diff\n"
        "After=network-online.target graphical-session.target\n\n"
        "[Service]\n"
        "Type=oneshot\n"
        "Nice=15\n"
        "IOSchedulingClass=idle\n"
        f"{env_line}"
        f"ExecStart={cmd} watch-run\n"
    )

    timer_text = (
        "[Unit]\n"
        "Description=Sentinux periodic security monitoring timer\n\n"
        "[Timer]\n"
        f"OnCalendar={on_calendar}\n"
        "Persistent=true\n"
        "RandomizedDelaySec=5m\n\n"
        "[Install]\n"
        "WantedBy=timers.target\n"
    )
    return service_text, timer_text


def _run_systemctl_user(*args: str) -> tuple[bool, str]:
    if not shutil.which("systemctl"):
        return False, "systemctl introuvable sur ce système."
    try:
        proc = subprocess.run(
            ["systemctl", "--user", *args],
            capture_output=True,
            text=True,
            timeout=10,
        )
        out = (proc.stdout or proc.stderr or "").strip()
        return proc.returncode == 0, out
    except Exception as exc:
        return False, str(exc)


def enable_schedule(cfg: ScheduleConfig) -> tuple[bool, str]:
    """Write systemd --user units, reload daemon, and enable/start sentinux-watch.timer."""
    cfg.enabled = True
    save_schedule_config(cfg)

    unit_dir = get_systemd_user_dir()
    unit_dir.mkdir(parents=True, exist_ok=True)
    service_txt, timer_txt = build_systemd_units(cfg.cadence)
    (unit_dir / SERVICE_NAME).write_text(service_txt, encoding="utf-8")
    (unit_dir / TIMER_NAME).write_text(timer_txt, encoding="utf-8")

    ok_reload, msg_reload = _run_systemctl_user("daemon-reload")
    if not ok_reload:
        return (
            False,
            f"Unités créées dans {unit_dir}, mais `systemctl --user` est indisponible ({msg_reload}).",
        )

    ok_en, msg_en = _run_systemctl_user("enable", "--now", TIMER_NAME)
    if not ok_en:
        return False, f"Échec activation du timer systemd --user : {msg_en}"

    return True, f"Surveillance planifiée activée ({cfg.cadence}) via systemd --user ({TIMER_NAME})."


def disable_schedule() -> tuple[bool, str]:
    """Stop and disable sentinux-watch.timer and mark schedule disabled."""
    cfg = load_schedule_config()
    cfg.enabled = False
    save_schedule_config(cfg)

    ok_dis, msg_dis = _run_systemctl_user("disable", "--now", TIMER_NAME)
    unit_dir = get_systemd_user_dir()
    for fname in (TIMER_NAME, SERVICE_NAME):
        p = unit_dir / fname
        if p.exists():
            try:
                p.unlink()
            except OSError:
                pass
    _run_systemctl_user("daemon-reload")
    if not ok_dis and "does not exist" not in msg_dis.lower() and "not loaded" not in msg_dis.lower():
        return True, f"Planification désactivée localement (note systemd : {msg_dis})."
    return True, "Surveillance planifiée désactivée."


def get_schedule_status() -> dict[str, str | bool | None]:
    """Return combined persisted schedule settings and live systemd --user timer state."""
    cfg = load_schedule_config()
    unit_dir = get_systemd_user_dir()
    timer_exists = (unit_dir / TIMER_NAME).exists()

    systemd_active = False
    next_trigger = ""
    if shutil.which("systemctl"):
        ok_act, out_act = _run_systemctl_user("is-active", TIMER_NAME)
        systemd_active = ok_act and out_act.strip() == "active"
        if systemd_active or timer_exists:
            ok_list, out_list = _run_systemctl_user(
                "show", TIMER_NAME, "--property=NextElapseUSecRealtime", "--value"
            )
            if ok_list and out_list.strip() and out_list.strip() != "n/a":
                next_trigger = out_list.strip()

    return {
        "enabled": cfg.enabled,
        "systemd_active": systemd_active,
        "timer_file_exists": timer_exists,
        "cadence": cfg.cadence,
        "notify_desktop": cfg.notify_desktop,
        "notify_only_regressions": cfg.notify_only_regressions,
        "next_trigger": next_trigger,
        "last_run_at": cfg.last_run_at,
        "last_status": cfg.last_status,
        "last_report_id": cfg.last_report_id,
    }


def _desktop_env() -> dict[str, str]:
    """Ensure DBUS_SESSION_BUS_ADDRESS is populated even when launched from systemd --user."""
    env = dict(os.environ)
    uid = os.getuid()
    bus_path = f"/run/user/{uid}/bus"
    if not env.get("DBUS_SESSION_BUS_ADDRESS") and Path(bus_path).exists():
        env["DBUS_SESSION_BUS_ADDRESS"] = f"unix:path={bus_path}"
    if not env.get("XDG_RUNTIME_DIR") and Path(f"/run/user/{uid}").exists():
        env["XDG_RUNTIME_DIR"] = f"/run/user/{uid}"
    return env


def send_desktop_notification(
    title: str,
    body: str,
    *,
    urgency: str = "normal",
    icon: str = "sentinux",
) -> tuple[bool, str]:
    """Send a native freedesktop notification (Ubuntu, Debian, Fedora: GNOME/KDE/XFCE).

    Tries `notify-send` first, then falls back cleanly to `gdbus` (`org.freedesktop.Notifications`).
    """
    env = _desktop_env()
    icon_arg = icon
    if not Path(icon).exists():
        sys_icon = Path("/usr/share/icons/hicolor/scalable/apps/sentinux.svg")
        if sys_icon.exists():
            icon_arg = str(sys_icon)

    if shutil.which("notify-send"):
        try:
            proc = subprocess.run(
                [
                    "notify-send",
                    "--app-name=Sentinux",
                    f"--urgency={urgency}",
                    f"--icon={icon_arg}",
                    title,
                    body,
                ],
                env=env,
                capture_output=True,
                text=True,
                timeout=6,
            )
            if proc.returncode == 0:
                return True, "Notification envoyée via notify-send."
        except Exception:
            pass

    if shutil.which("gdbus"):
        urg_byte = 2 if urgency == "critical" else (0 if urgency == "low" else 1)
        try:
            proc = subprocess.run(
                [
                    "gdbus",
                    "call",
                    "--session",
                    "--dest",
                    "org.freedesktop.Notifications",
                    "--object-path",
                    "/org/freedesktop/Notifications",
                    "--method",
                    "org.freedesktop.Notifications.Notify",
                    "Sentinux",
                    "0",
                    icon_arg,
                    title,
                    body,
                    "[]",
                    f'{{"urgency": <byte {urg_byte}>}}',
                    "8000",
                ],
                env=env,
                capture_output=True,
                text=True,
                timeout=6,
            )
            if proc.returncode == 0:
                return True, "Notification envoyée via D-Bus (org.freedesktop.Notifications)."
            return False, f"Échec notification D-Bus : {(proc.stderr or proc.stdout).strip()}"
        except Exception as exc:
            return False, f"Erreur notification D-Bus : {exc}"

    return False, "Aucun serveur de notifications bureau disponible (`notify-send` / `gdbus` introuvables)."


def format_watch_notification(report: AuditReport) -> tuple[str, str, str]:
    """Build (title, body, urgency) for a scheduled audit notification."""
    diff = report.diff
    if diff and diff.has_regressions:
        parts: list[str] = []
        if diff.score_delta < 0:
            parts.append(f"Score {diff.previous_score} → {report.security_score}/100 ({diff.score_delta:+d})")
        if diff.new_findings:
            parts.append(f"+{len(diff.new_findings)} nouvelle(s) faille(s)")
        if diff.new_exposed_ports:
            parts.append(f"+{len(diff.new_exposed_ports)} port(s) exposé(s)")
        if diff.new_cves:
            parts.append(f"+{len(diff.new_cves)} CVE")
        if diff.new_leak_alerts:
            parts.append(f"+{diff.new_leak_alerts} fuite(s) réseau")
        summary = " · ".join(parts) or f"Score {report.security_score}/100 ({report.risk_grade})"
        return (
            f"Sentinux — Régression sécurité détectée ({report.security_score}/100)",
            f"{summary}. Ouvrez Sentinux ou lancez `sentinux diff`.",
            "critical",
        )

    delta_txt = ""
    if diff:
        delta_txt = f" (diff : {diff.score_delta:+d} pts, +{len(diff.new_findings)} / -{len(diff.resolved_findings)})"
    return (
        f"Sentinux — Audit planifié OK ({report.security_score}/100, Note {report.risk_grade})",
        f"{report.os_info.distro_name}{delta_txt}. Aucune nouvelle régression critique.",
        "normal",
    )


def record_watch_run_result(report: AuditReport, status_note: str) -> ScheduleConfig:
    """Update schedule.json metadata after a scheduled watch-run."""
    cfg = load_schedule_config()
    cfg.last_run_at = datetime.now(UTC).isoformat()
    cfg.last_report_id = report.report_id
    cfg.last_status = status_note
    save_schedule_config(cfg)
    return cfg


def run_scheduled_watch_audit(
    *,
    force_notify: bool = False,
    deep_scan: bool = False,
) -> tuple[AuditReport, bool, str]:
    """Run a local audit, compute diff vs previous, and trigger desktop notification if needed."""
    from sentinux.audit_service import run_full_audit
    from sentinux.models import AIConfig, AIProviderType, AuditOptions, TargetConfig, TargetMode

    cfg = load_schedule_config()
    opts = AuditOptions(
        include_hardening=True,
        include_containers=cfg.include_containers,
        include_hygiene=cfg.include_hygiene,
        include_packages=True,
        include_cve_lookup=cfg.include_cve,
        include_network=cfg.include_network,
        deep_scan=deep_scan,
        network_capture_seconds=0,
        ask_ai=False,
        risk_acknowledged=True,
    )
    report = run_full_audit(
        TargetConfig(mode=TargetMode.LOCAL, use_sudo=False),
        AIConfig(provider=AIProviderType.NONE),
        opts,
    )

    should_notify = False
    if cfg.notify_desktop or force_notify:
        if force_notify or not cfg.notify_only_regressions:
            should_notify = True
        elif report.diff is None:
            # First baseline run: inform user if critical/high issues exist
            should_notify = report.security_score < 75
        else:
            should_notify = report.diff.has_regressions

    notified = False
    notify_msg = "Aucune régression — notification silencieuse."
    if should_notify:
        title, body, urgency = format_watch_notification(report)
        notified, notify_msg = send_desktop_notification(title, body, urgency=urgency)

    status_note = (
        f"Score {report.security_score}/100 ({report.risk_grade})"
        + (f", diff {report.diff.score_delta:+d}" if report.diff else "")
        + f" — {notify_msg}"
    )
    record_watch_run_result(report, status_note)
    return report, notified, notify_msg
