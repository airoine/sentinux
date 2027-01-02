#!/usr/bin/env bash
set -euo pipefail

# Build and GPG-sign a standards-compliant RPM / DNF repository (Fedora)
# from one or more already-signed .rpm packages into <site_dir>/rpm.
#
# Required environment variables:
#   SITE_DIR           Target site root (e.g. ./gh-pages-site)
#   RPM_DIR            Directory containing signed sentinux-*.noarch.rpm file(s)
#   GPG_KEY_ID         GPG key fingerprint or ID already imported in GNUPGHOME
# Optional environment variables:
#   GPG_PASSPHRASE_FILE Path to file containing GPG passphrase (for non-interactive signing)
#   REPO_BASE_URL      Public base URL (default: https://airoine.github.io/sentinux)
#   KEEP_VERSIONS      Number of latest .rpm versions to retain (default: 5)

SITE_DIR="${SITE_DIR:?SITE_DIR is required}"
RPM_DIR="${RPM_DIR:?RPM_DIR is required}"
GPG_KEY_ID="${GPG_KEY_ID:?GPG_KEY_ID is required}"
GPG_PASSPHRASE_FILE="${GPG_PASSPHRASE_FILE:-}"
REPO_BASE_URL="${REPO_BASE_URL:-https://airoine.github.io/sentinux}"
REPO_BASE_URL="${REPO_BASE_URL%/}"
KEEP_VERSIONS="${KEEP_VERSIONS:-5}"

RPM_REPO_DIR="${SITE_DIR}/rpm"
PKG_DIR="${RPM_REPO_DIR}/packages"

mkdir -p "${PKG_DIR}"

shopt -s nullglob
new_rpms=("${RPM_DIR}"/sentinux-*.rpm)
shopt -u nullglob
if [[ ${#new_rpms[@]} -eq 0 ]]; then
  echo "Error: no sentinux-*.rpm found in ${RPM_DIR}" >&2
  exit 1
fi

for rpm_file in "${new_rpms[@]}"; do
  cp -f "${rpm_file}" "${PKG_DIR}/"
done

# Remove legacy distro-pinned .fc*.noarch.rpm packages (which required python(abi)=3.13)
# once universal Python-ABI-independent .noarch.rpm packages are present.
shopt -s nullglob
universal_rpms=()
legacy_fc_rpms=()
for p in "${PKG_DIR}"/sentinux-*.rpm; do
  if [[ "$(basename "${p}")" == *.fc*.noarch.rpm ]]; then
    legacy_fc_rpms+=("${p}")
  else
    universal_rpms+=("${p}")
  fi
done
shopt -u nullglob
if [[ ${#universal_rpms[@]} -gt 0 && ${#legacy_fc_rpms[@]} -gt 0 ]]; then
  for old_fc in "${legacy_fc_rpms[@]}"; do
    echo "Pruning legacy Python-ABI-pinned .rpm: $(basename "${old_fc}")"
    rm -f "${old_fc}"
  done
fi

# Retain only the newest KEEP_VERSIONS packages
mapfile -t all_rpms < <(
  python3 - "${PKG_DIR}" <<'PY'
import pathlib, re, sys
pool = pathlib.Path(sys.argv[1])
def ver_key(p: pathlib.Path):
    m = re.search(r"sentinux-([^-]+)-", p.name)
    raw = m.group(1) if m else "0"
    parts = [int(x) if x.isdigit() else x for x in re.split(r"([0-9]+)", raw)]
    return parts
for path in sorted(pool.glob("sentinux-*.rpm"), key=ver_key, reverse=True):
    print(path)
PY
)

if [[ ${#all_rpms[@]} -gt ${KEEP_VERSIONS} ]]; then
  for old_rpm in "${all_rpms[@]:${KEEP_VERSIONS}}"; do
    echo "Pruning old .rpm: $(basename "${old_rpm}")"
    rm -f "${old_rpm}"
  done
fi

# Build repodata/
createrepo_c --update "${RPM_REPO_DIR}"

# Sign repodata/repomd.xml -> repomd.xml.asc with SHA-256
GPG_SIGN_OPTS=(--batch --yes --digest-algo SHA256 --local-user "${GPG_KEY_ID}")
if [[ -n "${GPG_PASSPHRASE_FILE}" ]]; then
  GPG_SIGN_OPTS+=(--pinentry-mode loopback --passphrase-file "${GPG_PASSPHRASE_FILE}")
fi

rm -f "${RPM_REPO_DIR}/repodata/repomd.xml.asc"
gpg "${GPG_SIGN_OPTS[@]}" --detach-sign --armor \
  -o "${RPM_REPO_DIR}/repodata/repomd.xml.asc" \
  "${RPM_REPO_DIR}/repodata/repomd.xml"

# Ready-to-use Fedora / DNF .repo file (works with both dnf4 and dnf5)
cat > "${RPM_REPO_DIR}/sentinux.repo" <<EOF
[sentinux]
name=Sentinux Linux Security Auditor
baseurl=${REPO_BASE_URL}/rpm
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey=${REPO_BASE_URL}/sentinux.asc
EOF

echo "RPM repository built and signed in ${RPM_REPO_DIR}"
ls -la "${PKG_DIR}" "${RPM_REPO_DIR}/repodata"
