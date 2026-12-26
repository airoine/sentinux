#!/usr/bin/env bash
set -euo pipefail

# Installateur local universel Sentinux (Ubuntu / Debian / Fedora — Desktop & Serveur)
# Usage :
#   sudo ./packaging/install.sh              # Installe CLI + GUI bureau (si bureau détecté)
#   sudo ./packaging/install.sh --cli-only   # Installe uniquement la CLI (idéal serveur)
#   sudo ./packaging/install.sh --uninstall  # Désinstalle proprement Sentinux

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
INSTALL_DIR="/opt/sentinux"
CLI_ONLY=0
UNINSTALL=0

for arg in "$@"; do
  case "$arg" in
    --cli-only) CLI_ONLY=1 ;;
    --uninstall) UNINSTALL=1 ;;
    *) echo "Option inconnue : $arg" >&2; exit 1 ;;
  esac
done

if [ "$EUID" -ne 0 ]; then
  echo "Veuillez lancer ce script avec sudo : sudo $0 $*" >&2
  exit 1
fi

if [ "$UNINSTALL" -eq 1 ]; then
  rm -rf "${INSTALL_DIR}" \
    /usr/local/bin/sentinux \
    /usr/local/bin/sentinux-gui \
    /usr/local/bin/sentinux-tray \
    /usr/share/applications/sentinux.desktop \
    /usr/share/icons/hicolor/scalable/apps/sentinux.svg
  command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database /usr/share/applications || true
  echo "Sentinux désinstallé."
  exit 0
fi

# Installation optionnelle des dépendances système GTK4 sur poste bureau
if [ "$CLI_ONLY" -eq 0 ]; then
  if command -v apt-get >/dev/null 2>&1; then
    apt-get update -qq
    apt-get install -y python3-venv python3-gi gir1.2-gtk-4.0 gir1.2-secret-1 >/dev/null
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y python3 python3-gobject gtk4 libsecret >/dev/null
  fi
fi

rm -rf "${INSTALL_DIR}"
mkdir -p "${INSTALL_DIR}"
python3 -m venv --system-site-packages "${INSTALL_DIR}/.venv"
"${INSTALL_DIR}/.venv/bin/pip" install --quiet --upgrade pip
"${INSTALL_DIR}/.venv/bin/pip" install --quiet "${ROOT_DIR}"

ln -sf "${INSTALL_DIR}/.venv/bin/sentinux" /usr/local/bin/sentinux
ln -sf "${INSTALL_DIR}/.venv/bin/sentinux-gui" /usr/local/bin/sentinux-gui
ln -sf "${INSTALL_DIR}/.venv/bin/sentinux-tray" /usr/local/bin/sentinux-tray

if [ "$CLI_ONLY" -eq 0 ]; then
  install -Dm0644 "${ROOT_DIR}/packaging/assets/sentinux.desktop" /usr/share/applications/sentinux.desktop
  install -Dm0644 "${ROOT_DIR}/packaging/assets/sentinux.svg" /usr/share/icons/hicolor/scalable/apps/sentinux.svg
  command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database /usr/share/applications || true
  command -v gtk-update-icon-cache >/dev/null 2>&1 && gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor || true
fi

echo "✅ Sentinux installé !"
echo "  • Ligne de commande (serveur / PC) : sentinux --help"
if [ "$CLI_ONLY" -eq 0 ]; then
  echo "  • Application bureau (GNOME/KDE)   : sentinux-gui (ou via le menu Applications -> Sentinux)"
fi
