#!/usr/bin/env bash
set -euo pipefail

# Build and GPG-sign a standards-compliant APT repository (Ubuntu, Debian, Raspberry Pi OS)
# from one or more .deb packages into <site_dir>/apt.
#
# Required environment variables:
#   SITE_DIR           Target site root (e.g. ./gh-pages-site)
#   DEB_DIR            Directory containing newly built sentinux_*_all.deb file(s)
#   GPG_KEY_ID         GPG key fingerprint or ID already imported in GNUPGHOME
# Optional environment variables:
#   GPG_PASSPHRASE_FILE Path to file containing GPG passphrase (for non-interactive signing)
#   REPO_BASE_URL      Public base URL (default: https://airoine.github.io/sentinux)
#   KEEP_VERSIONS      Number of latest .deb versions to retain in pool (default: 5)

SITE_DIR="${SITE_DIR:?SITE_DIR is required}"
DEB_DIR="${DEB_DIR:?DEB_DIR is required}"
GPG_KEY_ID="${GPG_KEY_ID:?GPG_KEY_ID is required}"
GPG_PASSPHRASE_FILE="${GPG_PASSPHRASE_FILE:-}"
REPO_BASE_URL="${REPO_BASE_URL:-https://airoine.github.io/sentinux}"
REPO_BASE_URL="${REPO_BASE_URL%/}"
KEEP_VERSIONS="${KEEP_VERSIONS:-5}"

APT_DIR="${SITE_DIR}/apt"
POOL_DIR="${APT_DIR}/pool/main/s/sentinux"
DIST_DIR="${APT_DIR}/dists/stable"
ARCHES=("all" "amd64" "arm64" "armhf" "i386")

mkdir -p "${POOL_DIR}"

shopt -s nullglob
new_debs=("${DEB_DIR}"/sentinux_*_all.deb)
shopt -u nullglob
if [[ ${#new_debs[@]} -eq 0 ]]; then
  echo "Error: no sentinux_*_all.deb found in ${DEB_DIR}" >&2
  exit 1
fi

for deb in "${new_debs[@]}"; do
  cp -f "${deb}" "${POOL_DIR}/"
done

# Retain only the newest KEEP_VERSIONS packages (sorted by Debian version order)
mapfile -t all_debs < <(
  python3 - "${POOL_DIR}" <<'PY'
import pathlib, re, sys
pool = pathlib.Path(sys.argv[1])
def ver_key(p: pathlib.Path):
    m = re.search(r"sentinux_([^_]+)_all\.deb$", p.name)
    raw = m.group(1) if m else "0"
    parts = [int(x) if x.isdigit() else x for x in re.split(r"([0-9]+)", raw)]
    return parts
for path in sorted(pool.glob("sentinux_*_all.deb"), key=ver_key, reverse=True):
    print(path)
PY
)

if [[ ${#all_debs[@]} -gt ${KEEP_VERSIONS} ]]; then
  for old_deb in "${all_debs[@]:${KEEP_VERSIONS}}"; do
    echo "Pruning old .deb: $(basename "${old_deb}")"
    rm -f "${old_deb}"
  done
fi

# Generate binary-all index (holds Architecture: all packages) and valid arch stubs
rm -rf "${DIST_DIR}"
for arch in "${ARCHES[@]}"; do
  mkdir -p "${DIST_DIR}/main/binary-${arch}"
done

(
  cd "${APT_DIR}"
  dpkg-scanpackages --multiversion --arch all pool/main > "${DIST_DIR}/main/binary-all/Packages"
)
gzip -9nkf "${DIST_DIR}/main/binary-all/Packages"

for arch in amd64 arm64 armhf i386; do
  : > "${DIST_DIR}/main/binary-${arch}/Packages"
  gzip -9nkf "${DIST_DIR}/main/binary-${arch}/Packages"
done

# Generate Release metadata with SHA256/SHA512 checksums
apt-ftparchive \
  -o APT::FTPArchive::Release::Origin="Sentinux" \
  -o APT::FTPArchive::Release::Label="Sentinux" \
  -o APT::FTPArchive::Release::Suite="stable" \
  -o APT::FTPArchive::Release::Codename="stable" \
  -o APT::FTPArchive::Release::Architectures="${ARCHES[*]}" \
  -o APT::FTPArchive::Release::Components="main" \
  -o APT::FTPArchive::Release::Description="Sentinux Linux Security Auditor — Official APT Repository" \
  release "${DIST_DIR}" > "${DIST_DIR}/Release"

# Sign Release -> Release.gpg (detached) and InRelease (clearsigned) with SHA-256
GPG_SIGN_OPTS=(--batch --yes --digest-algo SHA256 --local-user "${GPG_KEY_ID}")
if [[ -n "${GPG_PASSPHRASE_FILE}" ]]; then
  GPG_SIGN_OPTS+=(--pinentry-mode loopback --passphrase-file "${GPG_PASSPHRASE_FILE}")
fi

rm -f "${DIST_DIR}/Release.gpg" "${DIST_DIR}/InRelease"
gpg "${GPG_SIGN_OPTS[@]}" -abs -o "${DIST_DIR}/Release.gpg" "${DIST_DIR}/Release"
gpg "${GPG_SIGN_OPTS[@]}" --clearsign -o "${DIST_DIR}/InRelease" "${DIST_DIR}/Release"

# Ready-to-use DEB822 .sources file (Ubuntu 22.04+/24.04+, Debian 12/13, Mint, Raspberry Pi OS)
cat > "${APT_DIR}/sentinux.sources" <<EOF
Types: deb
URIs: ${REPO_BASE_URL}/apt
Suites: stable
Components: main
Signed-By: /usr/share/keyrings/sentinux-archive-keyring.gpg
EOF

echo "APT repository built and signed in ${APT_DIR}"
ls -la "${POOL_DIR}" "${DIST_DIR}"
