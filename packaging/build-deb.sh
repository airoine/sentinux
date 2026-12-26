#!/usr/bin/env bash
set -euo pipefail

# Construit un paquet natif Debian / Ubuntu (.deb) dans dist/
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION="$(python3 -c "import tomllib, pathlib; print(tomllib.loads(pathlib.Path('${ROOT_DIR}/pyproject.toml').read_text())['project']['version'])")"
PKG_NAME="sentinux"
STAGE_DIR="${ROOT_DIR}/build/deb/${PKG_NAME}_${VERSION}_all"
OUT_DIR="${ROOT_DIR}/dist"

rm -rf "${STAGE_DIR}"
mkdir -p \
  "${STAGE_DIR}/DEBIAN" \
  "${STAGE_DIR}/usr/lib/python3/dist-packages" \
  "${STAGE_DIR}/usr/bin" \
  "${STAGE_DIR}/usr/share/applications" \
  "${STAGE_DIR}/usr/share/icons/hicolor/scalable/apps" \
  "${STAGE_DIR}/usr/share/doc/${PKG_NAME}" \
  "${OUT_DIR}"

# Code Python Sentinux
cp -r "${ROOT_DIR}/src/sentinux" "${STAGE_DIR}/usr/lib/python3/dist-packages/sentinux"
find "${STAGE_DIR}/usr/lib/python3/dist-packages/sentinux" -name "__pycache__" -exec rm -rf {} +

# Exécutables CLI et GUI bureau
cat > "${STAGE_DIR}/usr/bin/sentinux" <<'EOF'
#!/usr/bin/python3
import sys
from sentinux.cli import app

if __name__ == "__main__":
    sys.exit(app())
EOF
chmod 0755 "${STAGE_DIR}/usr/bin/sentinux"

cat > "${STAGE_DIR}/usr/bin/sentinux-gui" <<'EOF'
#!/usr/bin/python3
import sys
from sentinux.gui import launch_gui

if __name__ == "__main__":
    sys.exit(launch_gui())
EOF
chmod 0755 "${STAGE_DIR}/usr/bin/sentinux-gui"

cat > "${STAGE_DIR}/usr/bin/sentinux-tray" <<'EOF'
#!/usr/bin/python3
import sys
from sentinux.tray import run_tray_app

if __name__ == "__main__":
    sys.exit(run_tray_app())
EOF
chmod 0755 "${STAGE_DIR}/usr/bin/sentinux-tray"

# Lanceur bureau GNOME/KDE/XFCE + icône SVG
install -m 0644 "${ROOT_DIR}/packaging/assets/sentinux.desktop" "${STAGE_DIR}/usr/share/applications/sentinux.desktop"
install -m 0644 "${ROOT_DIR}/packaging/assets/sentinux.svg" "${STAGE_DIR}/usr/share/icons/hicolor/scalable/apps/sentinux.svg"
install -m 0644 "${ROOT_DIR}/LICENSE" "${STAGE_DIR}/usr/share/doc/${PKG_NAME}/copyright"

# Métadonnées Debian
cat > "${STAGE_DIR}/DEBIAN/control" <<EOF
Package: ${PKG_NAME}
Version: ${VERSION}
Section: admin
Priority: optional
Architecture: all
Maintainer: Sentinux Contributors <https://github.com/airoine/sentinux>
Homepage: https://github.com/airoine/sentinux
Depends: python3 (>= 3.11), python3-typer, python3-rich, python3-httpx, python3-paramiko, python3-cryptography, python3-dotenv
Recommends: python3-gi, gir1.2-gtk-4.0, gir1.2-secret-1, libnotify-bin, tcpdump
Description: AI-assisted Linux security auditor and network leak analyzer
 Sentinux audits local Linux workstations and remote SSH servers (Ubuntu,
 Debian, Fedora) for software vulnerabilities (CVE), hardening weaknesses,
 and inbound/outbound network leaks. Includes a server CLI and a native
 GTK 4 desktop interface with a fail-closed AI privacy scrubber.
EOF

cat > "${STAGE_DIR}/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database /usr/share/applications >/dev/null 2>&1 || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor >/dev/null 2>&1 || true
fi
exit 0
EOF
chmod 0755 "${STAGE_DIR}/DEBIAN/postinst"

DEB_PATH="${OUT_DIR}/${PKG_NAME}_${VERSION}_all.deb"
dpkg-deb --root-owner-group --build "${STAGE_DIR}" "${DEB_PATH}"
echo "Paquet .deb généré : ${DEB_PATH}"
