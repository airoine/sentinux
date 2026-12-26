"""Native GTK 4 desktop application for Sentinux (Ubuntu, Debian, Fedora)."""

from __future__ import annotations

import glob
import os
import sys


def _ensure_system_gi_on_path() -> None:
    """Allow importing distro-provided PyGObject (gi) even when running from a virtualenv."""
    try:
        import gi  # noqa: F401
        return
    except ImportError:
        pass

    candidates = [
        "/usr/lib/python3/dist-packages",
        *glob.glob("/usr/lib64/python3.*/site-packages"),
        *glob.glob("/usr/lib/python3.*/site-packages"),
    ]
    for path in candidates:
        if os.path.isdir(path) and path not in sys.path:
            sys.path.append(path)


def check_gui_available() -> tuple[bool, str]:
    """Check whether a graphical display and GTK 4 bindings are available."""
    if not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        return (
            False,
            "Aucun affichage graphique détecté (session serveur/SSH). "
            "Utilisez la ligne de commande : `sentinux audit --help`.",
        )

    _ensure_system_gi_on_path()
    try:
        import gi

        gi.require_version("Gtk", "4.0")
        from gi.repository import Gtk  # noqa: F401

        return True, "GTK 4 prêt"
    except Exception as exc:
        return (
            False,
            f"GTK 4 (PyGObject) est requis pour l'interface graphique ({exc}).\n"
            "• Ubuntu / Debian : sudo apt install python3-gi gir1.2-gtk-4.0\n"
            "• Fedora          : sudo dnf install python3-gobject gtk4",
        )


def launch_gui(initial_page: str | None = None) -> int:
    """Start the native GTK 4 Sentinux desktop application (optionally jumping to a specific page)."""
    ok, msg = check_gui_available()
    if not ok:
        print(f"[Sentinux GUI] {msg}", file=sys.stderr)
        return 1

    from sentinux.gui.app import run_gtk_app

    return run_gtk_app(initial_page=initial_page)
