"""Native Linux top-bar system tray icon (StatusNotifierItem + DBusMenu over Gio D-Bus).

Cross-distro & zero extra dependencies:
- Uses only `gi.repository.Gio` and `GLib` (already provided by `python3-gi` on Ubuntu/Debian
  and `python3-gobject` on Fedora — no GTK 3 or AyatanaAppIndicator3 dependency required).
- Works out-of-the-box on Ubuntu (ubuntu-appindicators), KDE Plasma, XFCE, Cinnamon, MATE,
  LXQt, and Waybar/Sway/Hyprland, and on vanilla GNOME (Fedora Workstation / Debian GNOME)
  when the standard AppIndicator GNOME Shell extension is enabled.
"""

from __future__ import annotations

import os
import shutil
import signal
import subprocess
import sys
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from sentinux.audit_service import list_saved_reports
from sentinux.gui import _ensure_system_gi_on_path
from sentinux.i18n import get_active_language, t
from sentinux.models import AuditReport, Severity

TRAY_BUS_NAME = "io.github.sentinux.Tray"
SNI_OBJECT_PATH = "/StatusNotifierItem"
MENU_OBJECT_PATH = "/StatusNotifierMenu"
WATCHER_BUS_NAME = "org.kde.StatusNotifierWatcher"
WATCHER_OBJECT_PATH = "/StatusNotifierWatcher"
WATCHER_INTERFACE = "org.kde.StatusNotifierWatcher"

SNI_INTROSPECTION_XML = """
<node>
  <interface name="org.kde.StatusNotifierItem">
    <property name="Category" type="s" access="read"/>
    <property name="Id" type="s" access="read"/>
    <property name="Title" type="s" access="read"/>
    <property name="Status" type="s" access="read"/>
    <property name="WindowId" type="i" access="read"/>
    <property name="IconName" type="s" access="read"/>
    <property name="IconThemePath" type="s" access="read"/>
    <property name="IconPixmap" type="a(iiay)" access="read"/>
    <property name="OverlayIconName" type="s" access="read"/>
    <property name="OverlayIconPixmap" type="a(iiay)" access="read"/>
    <property name="AttentionIconName" type="s" access="read"/>
    <property name="AttentionIconPixmap" type="a(iiay)" access="read"/>
    <property name="IconAccessibleDesc" type="s" access="read"/>
    <property name="AttentionAccessibleDesc" type="s" access="read"/>
    <property name="ToolTip" type="(sa(iiay)ss)" access="read"/>
    <property name="ItemIsMenu" type="b" access="read"/>
    <property name="Menu" type="o" access="read"/>
    <property name="XAyatanaLabel" type="s" access="read"/>
    <property name="XAyatanaLabelGuide" type="s" access="read"/>
    <property name="XAyatanaOrderingIndex" type="u" access="read"/>
    <method name="ContextMenu">
      <arg name="x" type="i" direction="in"/>
      <arg name="y" type="i" direction="in"/>
    </method>
    <method name="Activate">
      <arg name="x" type="i" direction="in"/>
      <arg name="y" type="i" direction="in"/>
    </method>
    <method name="SecondaryActivate">
      <arg name="x" type="i" direction="in"/>
      <arg name="y" type="i" direction="in"/>
    </method>
    <method name="Scroll">
      <arg name="delta" type="i" direction="in"/>
      <arg name="orientation" type="s" direction="in"/>
    </method>
    <method name="XAyatanaSecondaryActivate">
      <arg name="timestamp" type="u" direction="in"/>
    </method>
    <signal name="NewTitle"/>
    <signal name="NewIcon"/>
    <signal name="NewAttentionIcon"/>
    <signal name="NewOverlayIcon"/>
    <signal name="NewToolTip"/>
    <signal name="NewStatus">
      <arg name="status" type="s"/>
    </signal>
    <signal name="NewIconThemePath">
      <arg name="icon_theme_path" type="s"/>
    </signal>
    <signal name="XAyatanaNewLabel">
      <arg name="label" type="s"/>
      <arg name="guide" type="s"/>
    </signal>
  </interface>
</node>
"""

DBUSMENU_INTROSPECTION_XML = """
<node>
  <interface name="com.canonical.dbusmenu">
    <property name="Version" type="u" access="read"/>
    <property name="TextDirection" type="s" access="read"/>
    <property name="Status" type="s" access="read"/>
    <property name="IconThemePath" type="as" access="read"/>
    <method name="GetLayout">
      <arg name="parentId" type="i" direction="in"/>
      <arg name="recursionDepth" type="i" direction="in"/>
      <arg name="propertyNames" type="as" direction="in"/>
      <arg name="revision" type="u" direction="out"/>
      <arg name="layout" type="(ia{sv}av)" direction="out"/>
    </method>
    <method name="GetGroupProperties">
      <arg name="ids" type="ai" direction="in"/>
      <arg name="propertyNames" type="as" direction="in"/>
      <arg name="properties" type="a(ia{sv})" direction="out"/>
    </method>
    <method name="GetProperty">
      <arg name="id" type="i" direction="in"/>
      <arg name="name" type="s" direction="in"/>
      <arg name="value" type="v" direction="out"/>
    </method>
    <method name="Event">
      <arg name="id" type="i" direction="in"/>
      <arg name="eventId" type="s" direction="in"/>
      <arg name="data" type="v" direction="in"/>
      <arg name="timestamp" type="u" direction="in"/>
    </method>
    <method name="EventGroup">
      <arg name="events" type="a(isvu)" direction="in"/>
      <arg name="idErrors" type="ai" direction="out"/>
    </method>
    <method name="AboutToShow">
      <arg name="id" type="i" direction="in"/>
      <arg name="needUpdate" type="b" direction="out"/>
    </method>
    <method name="AboutToShowGroup">
      <arg name="ids" type="ai" direction="in"/>
      <arg name="updatesNeeded" type="ai" direction="out"/>
      <arg name="idErrors" type="ai" direction="out"/>
    </method>
    <signal name="ItemsPropertiesUpdated">
      <arg name="updatedProps" type="a(ia{sv})"/>
      <arg name="removedProps" type="a(ias)"/>
    </signal>
    <signal name="LayoutUpdated">
      <arg name="revision" type="u"/>
      <arg name="parent" type="i"/>
    </signal>
    <signal name="ItemActivationRequested">
      <arg name="id" type="i"/>
      <arg name="timestamp" type="u"/>
    </signal>
  </interface>
</node>
"""


@dataclass
class TrayMenuItem:
    """Declarative menu item independent of D-Bus/GLib for clean unit testing."""

    item_id: int
    label: str = ""
    enabled: bool = True
    is_separator: bool = False
    action: str = ""


def resolve_tray_icon() -> tuple[str, str]:
    """Return (icon_name, icon_theme_path) pointing to Sentinux's SVG or a safe fallback."""
    candidates = [
        Path("/usr/share/icons/hicolor/scalable/apps"),
        Path(__file__).resolve().parents[2] / "packaging" / "assets",
    ]
    for directory in candidates:
        if (directory / "sentinux.svg").is_file():
            return "sentinux", str(directory)
    return "security-high-symbolic", ""


def _dbus_name_has_owner(bus_name: str) -> bool:
    """Check whether a session D-Bus name currently has an owner (safe, zero exceptions)."""
    if not shutil.which("gdbus"):
        _ensure_system_gi_on_path()
        try:
            import gi

            gi.require_version("Gio", "2.0")
            from gi.repository import Gio, GLib

            conn = Gio.bus_get_sync(Gio.BusType.SESSION, None)
            res = conn.call_sync(
                "org.freedesktop.DBus",
                "/org/freedesktop/DBus",
                "org.freedesktop.DBus",
                "NameHasOwner",
                GLib.Variant("(s)", (bus_name,)),
                GLib.VariantType("(b)"),
                Gio.DBusCallFlags.NONE,
                1500,
                None,
            )
            return bool(res.unpack()[0])
        except Exception:
            return False

    try:
        from sentinux.scheduler import _desktop_env

        proc = subprocess.run(
            [
                "gdbus",
                "call",
                "--session",
                "--dest",
                "org.freedesktop.DBus",
                "--object-path",
                "/org/freedesktop/DBus",
                "--method",
                "org.freedesktop.DBus.NameHasOwner",
                bus_name,
            ],
            env=_desktop_env(),
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=3,
        )
        return proc.returncode == 0 and "true" in proc.stdout.lower()
    except Exception:
        return False


def is_tray_running() -> bool:
    """Return True if an active Sentinux tray icon owns the session D-Bus name."""
    return _dbus_name_has_owner(TRAY_BUS_NAME)


def detect_tray_environment(lang: str | None = None) -> dict[str, Any]:
    """Detect desktop environment and StatusNotifierWatcher availability across Ubuntu/Debian/Fedora."""
    desktop = os.environ.get("XDG_CURRENT_DESKTOP", "") or os.environ.get("DESKTOP_SESSION", "")
    has_display = bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))
    watcher_active = _dbus_name_has_owner(WATCHER_BUS_NAME) if has_display else False
    running = _dbus_name_has_owner(TRAY_BUS_NAME) if has_display else False

    desktop_low = desktop.lower()
    if not has_display:
        hint = t("tray_hint_headless", lang=lang)
    elif watcher_active:
        hint = t("tray_hint_ready", lang=lang, desktop=desktop or "Linux")
    elif "gnome" in desktop_low:
        hint = t("tray_hint_gnome_ext", lang=lang)
    else:
        hint = t("tray_hint_no_watcher", lang=lang, desktop=desktop or "Linux")

    return {
        "has_display": has_display,
        "desktop": desktop or "unknown",
        "watcher_active": watcher_active,
        "tray_running": running,
        "hint": hint,
    }


def _short_trigger_label(raw_trigger: str) -> str:
    """Shorten systemd NextElapseUSecRealtime strings like 'Sun 2026-12-27 00:03:41 CET'."""
    cleaned = raw_trigger.strip()
    if not cleaned:
        return ""
    parts = cleaned.split()
    if len(parts) >= 3:
        # e.g. "Sun 2026-12-27 00:03:41" -> "2026-12-27 00:03"
        date_p = parts[1]
        time_p = parts[2][:5]
        return f"{date_p} {time_p}"
    return cleaned[:22]


def build_tray_menu_model(
    report: AuditReport | None,
    schedule_status: dict[str, Any],
    *,
    running_audit: bool = False,
    lang: str | None = None,
) -> tuple[str, str, list[TrayMenuItem]]:
    """Build (sni_status, tooltip_desc, menu_items) purely from report & schedule state."""
    code = lang or get_active_language()

    if running_audit:
        header_lbl = t("tray_hdr_running", lang=code)
        sni_status = "Active"
        tooltip_desc = header_lbl
    elif report is not None:
        crit_high = sum(
            1 for f in report.findings if f.severity in (Severity.CRITICAL, Severity.HIGH)
        )
        has_reg = bool(report.diff and report.diff.has_regressions)
        sni_status = "NeedsAttention" if (has_reg or report.security_score < 60 or crit_high > 0) else "Active"
        header_lbl = t(
            "tray_hdr_score",
            lang=code,
            score=report.security_score,
            grade=report.risk_grade,
        )
        if has_reg:
            header_lbl += f" · {t('tray_reg_tag', lang=code)}"
        tooltip_desc = header_lbl
    else:
        sni_status = "Active"
        header_lbl = t("tray_hdr_no_report", lang=code)
        tooltip_desc = header_lbl

    if report is not None:
        crit_high = sum(
            1 for f in report.findings if f.severity in (Severity.CRITICAL, Severity.HIGH)
        )
        dt_str = report.created_at[:16].replace("T", " ")
        diff_part = f" · diff {report.diff.score_delta:+d}" if report.diff else ""
        last_lbl = t(
            "tray_last_report_fmt",
            lang=code,
            date=dt_str,
            crit=crit_high,
            diff=diff_part,
        )
    else:
        last_lbl = t("tray_last_report_none", lang=code)

    is_sched_on = bool(schedule_status.get("systemd_active") or schedule_status.get("enabled"))
    next_raw = str(schedule_status.get("next_trigger") or "")
    cadence = str(schedule_status.get("cadence") or "daily")
    if is_sched_on and next_raw:
        next_lbl = t("tray_next_run_fmt", lang=code, when=_short_trigger_label(next_raw), cadence=cadence)
    elif is_sched_on:
        next_lbl = t("tray_next_run_cadence", lang=code, cadence=cadence)
    else:
        next_lbl = t("tray_next_run_off", lang=code)

    tooltip_desc = f"{tooltip_desc}\n{next_lbl}"

    items = [
        TrayMenuItem(item_id=1, label=header_lbl, enabled=False),
        TrayMenuItem(item_id=2, label=last_lbl, enabled=False),
        TrayMenuItem(item_id=3, label=next_lbl, enabled=False),
        TrayMenuItem(item_id=4, is_separator=True),
        TrayMenuItem(
            item_id=10,
            label=t("tray_act_open_report", lang=code),
            enabled=True,
            action="open_dashboard",
        ),
        TrayMenuItem(
            item_id=11,
            label=t("tray_act_run_quick", lang=code),
            enabled=not running_audit,
            action="run_quick",
        ),
        TrayMenuItem(
            item_id=12,
            label=t("tray_act_run_deep", lang=code),
            enabled=not running_audit,
            action="run_deep",
        ),
        TrayMenuItem(item_id=19, is_separator=True),
        TrayMenuItem(
            item_id=20,
            label=t("tray_act_open_monitoring", lang=code),
            enabled=True,
            action="open_monitoring",
        ),
        TrayMenuItem(
            item_id=21,
            label=t("tray_act_open_log", lang=code),
            enabled=True,
            action="open_log",
        ),
        TrayMenuItem(
            item_id=22,
            label=t("tray_act_refresh", lang=code),
            enabled=True,
            action="refresh",
        ),
        TrayMenuItem(item_id=29, is_separator=True),
        TrayMenuItem(
            item_id=30,
            label=t("tray_act_quit", lang=code),
            enabled=True,
            action="quit",
        ),
    ]
    return sni_status, tooltip_desc, items


def resolve_gui_exec_argv(page: str | None = None) -> list[str]:
    """Resolve the command argv to launch Sentinux GTK 4 GUI on a specific page."""
    for candidate in ("/usr/bin/sentinux", "/usr/local/bin/sentinux"):
        if Path(candidate).is_file() and os.access(candidate, os.X_OK):
            cmd = [candidate, "gui"]
            if page:
                cmd.extend(["--page", page])
            return cmd
    found = shutil.which("sentinux")
    if found:
        cmd = [found, "gui"]
        if page:
            cmd.extend(["--page", page])
        return cmd
    cmd = [sys.executable, "-m", "sentinux.cli", "gui"]
    if page:
        cmd.extend(["--page", page])
    return cmd


def run_tray_app() -> int:
    """Start the lightweight StatusNotifierItem top-bar tray icon (blocking GLib main loop)."""
    if not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        print(
            "[Sentinux Tray] Aucun affichage graphique détecté (session serveur/SSH).",
            file=sys.stderr,
        )
        return 1

    _ensure_system_gi_on_path()
    try:
        import gi

        gi.require_version("Gio", "2.0")
        gi.require_version("GLib", "2.0")
        from gi.repository import Gio, GLib
    except Exception as exc:
        print(
            f"[Sentinux Tray] PyGObject (Gio/GLib) requis ({exc}).\n"
            "• Ubuntu / Debian : sudo apt install python3-gi\n"
            "• Fedora          : sudo dnf install python3-gobject",
            file=sys.stderr,
        )
        return 1

    from sentinux.scheduler import get_schedule_status, run_scheduled_watch_audit

    sni_node = Gio.DBusNodeInfo.new_for_xml(SNI_INTROSPECTION_XML)
    menu_node = Gio.DBusNodeInfo.new_for_xml(DBUSMENU_INTROSPECTION_XML)
    icon_name, icon_theme_path = resolve_tray_icon()

    loop = GLib.MainLoop()
    state: dict[str, Any] = {
        "conn": None,
        "sni_status": "Active",
        "tooltip_desc": "Sentinux",
        "items": [],
        "revision": 1,
        "running_audit": False,
        "owned": False,
    }

    def _item_props_variant(item: TrayMenuItem) -> dict[str, Any]:
        if item.is_separator:
            return {
                "type": GLib.Variant("s", "separator"),
                "visible": GLib.Variant("b", True),
            }
        return {
            "label": GLib.Variant("s", item.label),
            "enabled": GLib.Variant("b", item.enabled),
            "visible": GLib.Variant("b", True),
        }

    def _build_layout_tuple(parent_id: int) -> tuple[int, dict[str, Any], list[Any]]:
        if parent_id == 0:
            children = [
                GLib.Variant(
                    "(ia{sv}av)",
                    (item.item_id, _item_props_variant(item), []),
                )
                for item in state["items"]
            ]
            return (
                0,
                {"children-display": GLib.Variant("s", "submenu")},
                children,
            )
        for item in state["items"]:
            if item.item_id == parent_id:
                return (item.item_id, _item_props_variant(item), [])
        return (parent_id, {}, [])

    def _emit_updates() -> None:
        conn = state["conn"]
        if conn is None:
            return
        try:
            conn.emit_signal(
                None,
                MENU_OBJECT_PATH,
                "com.canonical.dbusmenu",
                "LayoutUpdated",
                GLib.Variant("(ui)", (state["revision"], 0)),
            )
            conn.emit_signal(
                None,
                SNI_OBJECT_PATH,
                "org.kde.StatusNotifierItem",
                "NewStatus",
                GLib.Variant("(s)", (state["sni_status"],)),
            )
            conn.emit_signal(
                None,
                SNI_OBJECT_PATH,
                "org.kde.StatusNotifierItem",
                "NewToolTip",
                None,
            )
        except Exception:
            pass

    def _refresh_state(*, emit: bool = True) -> bool:
        try:
            saved = list_saved_reports()
            latest = saved[0] if saved else None
        except Exception:
            latest = None
        try:
            sched = get_schedule_status()
        except Exception:
            sched = {}

        sni_status, tooltip_desc, items = build_tray_menu_model(
            latest,
            sched,
            running_audit=state["running_audit"],
        )
        state["sni_status"] = sni_status
        state["tooltip_desc"] = tooltip_desc
        state["items"] = items
        state["revision"] += 1
        if emit:
            _emit_updates()
        return True

    def _spawn_gui(page: str | None = None) -> None:
        argv = resolve_gui_exec_argv(page)
        try:
            subprocess.Popen(
                argv,
                start_new_session=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        except Exception:
            pass

    def _trigger_audit(*, deep_scan: bool) -> None:
        if state["running_audit"]:
            return
        state["running_audit"] = True
        _refresh_state(emit=True)

        def _worker() -> None:
            try:
                run_scheduled_watch_audit(force_notify=True, deep_scan=deep_scan)
            except Exception:
                pass
            finally:
                def _finish() -> bool:
                    state["running_audit"] = False
                    _refresh_state(emit=True)
                    return False

                GLib.idle_add(_finish)

        threading.Thread(target=_worker, daemon=True).start()

    def _handle_action(item_id: int) -> None:
        action = ""
        for it in state["items"]:
            if it.item_id == item_id:
                action = it.action
                break
        if action == "open_dashboard":
            _spawn_gui("dashboard")
        elif action == "open_monitoring":
            _spawn_gui("monitoring")
        elif action == "open_log":
            _spawn_gui("log")
        elif action == "run_quick":
            _trigger_audit(deep_scan=False)
        elif action == "run_deep":
            _trigger_audit(deep_scan=True)
        elif action == "refresh":
            _refresh_state(emit=True)
        elif action == "quit":
            GLib.idle_add(loop.quit)

    def _sni_method_call(_conn, _sender, _path, _iface, method, _params, invocation):
        if method in ("Activate", "SecondaryActivate", "XAyatanaSecondaryActivate"):
            _spawn_gui("dashboard")
        invocation.return_value(None)

    def _sni_get_property(_conn, _sender, _path, _iface, prop_name):
        props: dict[str, Any] = {
            "Category": GLib.Variant("s", "ApplicationStatus"),
            "Id": GLib.Variant("s", "sentinux"),
            "Title": GLib.Variant("s", "Sentinux"),
            "Status": GLib.Variant("s", state["sni_status"]),
            "WindowId": GLib.Variant("i", 0),
            "IconName": GLib.Variant("s", icon_name),
            "IconThemePath": GLib.Variant("s", icon_theme_path),
            "IconPixmap": GLib.Variant("a(iiay)", []),
            "OverlayIconName": GLib.Variant("s", ""),
            "OverlayIconPixmap": GLib.Variant("a(iiay)", []),
            "AttentionIconName": GLib.Variant("s", icon_name),
            "AttentionIconPixmap": GLib.Variant("a(iiay)", []),
            "IconAccessibleDesc": GLib.Variant("s", "Sentinux"),
            "AttentionAccessibleDesc": GLib.Variant("s", state["tooltip_desc"]),
            "ToolTip": GLib.Variant("(sa(iiay)ss)", (icon_name, [], "Sentinux", state["tooltip_desc"])),
            "ItemIsMenu": GLib.Variant("b", False),
            "Menu": GLib.Variant("o", MENU_OBJECT_PATH),
            "XAyatanaLabel": GLib.Variant("s", ""),
            "XAyatanaLabelGuide": GLib.Variant("s", ""),
            "XAyatanaOrderingIndex": GLib.Variant("u", 0),
        }
        return props.get(prop_name)

    def _menu_method_call(_conn, _sender, _path, _iface, method, params, invocation):
        if method == "GetLayout":
            parent_id, _depth, _prop_names = params.unpack()
            layout_tuple = _build_layout_tuple(parent_id)
            invocation.return_value(GLib.Variant("(u(ia{sv}av))", (state["revision"], layout_tuple)))
        elif method == "GetGroupProperties":
            ids, _prop_names = params.unpack()
            id_set = set(ids)
            out = [
                (it.item_id, _item_props_variant(it))
                for it in state["items"]
                if not id_set or it.item_id in id_set
            ]
            invocation.return_value(GLib.Variant("(a(ia{sv}))", (out,)))
        elif method == "GetProperty":
            item_id, prop_name = params.unpack()
            val = GLib.Variant("s", "")
            for it in state["items"]:
                if it.item_id == item_id:
                    p = _item_props_variant(it)
                    if prop_name in p:
                        val = p[prop_name]
                    break
            invocation.return_value(GLib.Variant("(v)", (val,)))
        elif method == "AboutToShow":
            _refresh_state(emit=False)
            invocation.return_value(GLib.Variant("(b)", (True,)))
        elif method == "AboutToShowGroup":
            ids = params.unpack()[0]
            _refresh_state(emit=False)
            invocation.return_value(GLib.Variant("(aiai)", (list(ids), [])))
        elif method == "Event":
            item_id, event_id, _data, _ts = params.unpack()
            if event_id == "clicked":
                _handle_action(item_id)
            invocation.return_value(None)
        elif method == "EventGroup":
            events = params.unpack()[0]
            for item_id, event_id, _data, _ts in events:
                if event_id == "clicked":
                    _handle_action(item_id)
            invocation.return_value(GLib.Variant("(ai)", ([],)))
        else:
            invocation.return_value(None)

    def _menu_get_property(_conn, _sender, _path, _iface, prop_name):
        props = {
            "Version": GLib.Variant("u", 3),
            "TextDirection": GLib.Variant("s", "ltr"),
            "Status": GLib.Variant("s", "normal"),
            "IconThemePath": GLib.Variant("as", [icon_theme_path] if icon_theme_path else []),
        }
        return props.get(prop_name)

    def _register_with_watcher(conn) -> None:
        try:
            conn.call(
                WATCHER_BUS_NAME,
                WATCHER_OBJECT_PATH,
                WATCHER_INTERFACE,
                "RegisterStatusNotifierItem",
                GLib.Variant("(s)", (SNI_OBJECT_PATH,)),
                None,
                Gio.DBusCallFlags.NONE,
                3000,
                None,
                None,
            )
        except Exception:
            pass

    def _on_bus_acquired(conn, _name):
        state["conn"] = conn
        _refresh_state(emit=False)
        conn.register_object(
            SNI_OBJECT_PATH,
            sni_node.interfaces[0],
            _sni_method_call,
            _sni_get_property,
            None,
        )
        conn.register_object(
            MENU_OBJECT_PATH,
            menu_node.interfaces[0],
            _menu_method_call,
            _menu_get_property,
            None,
        )

    def _on_name_acquired(conn, _name):
        state["owned"] = True
        _register_with_watcher(conn)
        # Re-register automatically if GNOME Shell / Plasma panel restarts
        Gio.bus_watch_name_on_connection(
            conn,
            WATCHER_BUS_NAME,
            Gio.BusNameWatcherFlags.NONE,
            lambda c, _n, _owner: _register_with_watcher(c),
            None,
        )

    def _on_name_lost(_conn, _name):
        # Another Sentinux tray instance already owns the bus name (or session closed)
        loop.quit()

    owner_id = Gio.bus_own_name(
        Gio.BusType.SESSION,
        TRAY_BUS_NAME,
        Gio.BusNameOwnerFlags.NONE,
        _on_bus_acquired,
        _on_name_acquired,
        _on_name_lost,
    )

    # Periodic refresh every 60s so next-run countdown and new CLI/GUI audits stay fresh
    GLib.timeout_add_seconds(60, _refresh_state)

    def _sig_handler(*_args) -> None:
        GLib.idle_add(loop.quit)

    signal.signal(signal.SIGTERM, _sig_handler)
    signal.signal(signal.SIGINT, _sig_handler)

    try:
        loop.run()
    finally:
        Gio.bus_unown_name(owner_id)
    return 0
