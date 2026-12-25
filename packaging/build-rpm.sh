#!/usr/bin/env bash
set -euo pipefail

# Construit un paquet natif Fedora (.rpm) dans dist/ (à exécuter sur Fedora ou dans un conteneur Fedora)
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION="$(python3 -c "import tomllib, pathlib; print(tomllib.loads(pathlib.Path('${ROOT_DIR}/pyproject.toml').read_text())['project']['version'])")"
RPM_TOP="${ROOT_DIR}/build/rpmbuild"
OUT_DIR="${ROOT_DIR}/dist"

if ! command -v rpmbuild >/dev/null 2>&1; then
  echo "Erreur : rpmbuild est requis (sur Fedora : sudo dnf install rpm-build desktop-file-utils python3-devel)." >&2
  exit 1
fi

rm -rf "${RPM_TOP}"
mkdir -p "${RPM_TOP}"/{BUILD,RPMS,SOURCES,SPECS,SRPMS} "${OUT_DIR}"

TARBALL="${RPM_TOP}/SOURCES/sentinux-${VERSION}.tar.gz"
tar --exclude=".git" --exclude=".venv" --exclude="build" --exclude="dist" \
    --transform "s,^\.,sentinux-${VERSION}," \
    -czf "${TARBALL}" -C "${ROOT_DIR}" .

cp "${ROOT_DIR}/packaging/sentinux.spec" "${RPM_TOP}/SPECS/sentinux.spec"
rpmbuild --define "_topdir ${RPM_TOP}" -bb "${RPM_TOP}/SPECS/sentinux.spec"
cp "${RPM_TOP}"/RPMS/noarch/*.rpm "${OUT_DIR}/"
echo "Paquet .rpm généré dans : ${OUT_DIR}/"
ls -la "${OUT_DIR}"/*.rpm
