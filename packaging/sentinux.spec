%global __brp_python_bytecompile %{nil}
%global _python_bytecompile_extra 0

Name:           sentinux
Version:        1.5.5
Release:        1
Summary:        AI-assisted Linux security auditor & network leak analyzer (CLI + GTK4)

License:        GPL-3.0-or-later
URL:            https://github.com/airoine/sentinux
Source0:        %{name}-%{version}.tar.gz
BuildArch:      noarch

BuildRequires:  python3-devel
BuildRequires:  desktop-file-utils

Requires:       python3 >= 3.11
Requires:       python3-typer
Requires:       python3-rich
Requires:       python3-httpx
Requires:       python3-paramiko
Requires:       python3-cryptography
Requires:       python3-dotenv
Recommends:     python3-gobject
Recommends:     gtk4
Recommends:     libsecret
Recommends:     libnotify
Recommends:     tcpdump

%description
Sentinux audits local Linux workstations and remote SSH servers (Ubuntu,
Debian, Fedora) for software vulnerabilities (CVE), hardening weaknesses,
and inbound/outbound network leaks. Provides a server-friendly CLI and a
native GTK 4 desktop application with a strict fail-closed AI privacy guard.

%prep
%autosetup -n %{name}-%{version}

%install
mkdir -p %{buildroot}%{_datadir}/sentinux
cp -r src/sentinux %{buildroot}%{_datadir}/sentinux/sentinux
find %{buildroot}%{_datadir}/sentinux -name "__pycache__" -exec rm -rf {} +

mkdir -p %{buildroot}%{_bindir}
cat > %{buildroot}%{_bindir}/sentinux <<'EOF'
#!/usr/bin/python3
import sys
sys.path.insert(0, "/usr/share/sentinux")
from sentinux.cli import app

if __name__ == "__main__":
    sys.exit(app())
EOF
chmod 0755 %{buildroot}%{_bindir}/sentinux

cat > %{buildroot}%{_bindir}/sentinux-gui <<'EOF'
#!/usr/bin/python3
import sys
sys.path.insert(0, "/usr/share/sentinux")
from sentinux.gui import launch_gui

if __name__ == "__main__":
    sys.exit(launch_gui())
EOF
chmod 0755 %{buildroot}%{_bindir}/sentinux-gui

cat > %{buildroot}%{_bindir}/sentinux-tray <<'EOF'
#!/usr/bin/python3
import sys
sys.path.insert(0, "/usr/share/sentinux")
from sentinux.tray import run_tray_app

if __name__ == "__main__":
    sys.exit(run_tray_app())
EOF
chmod 0755 %{buildroot}%{_bindir}/sentinux-tray

install -Dm0644 packaging/assets/sentinux.desktop %{buildroot}%{_datadir}/applications/sentinux.desktop
install -Dm0644 packaging/assets/sentinux.svg %{buildroot}%{_datadir}/icons/hicolor/scalable/apps/sentinux.svg

%post
find %{_datadir}/sentinux -type d -name "__pycache__" -exec rm -rf {} + 2>/dev/null || true
python3 -m compileall -q %{_datadir}/sentinux/sentinux >/dev/null 2>&1 || true
if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database %{_datadir}/applications >/dev/null 2>&1 || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -q -t -f %{_datadir}/icons/hicolor >/dev/null 2>&1 || true
fi

%preun
if [ "$1" -eq 0 ]; then
    find %{_datadir}/sentinux -type d -name "__pycache__" -exec rm -rf {} + 2>/dev/null || true
fi

%check
desktop-file-validate %{buildroot}%{_datadir}/applications/sentinux.desktop

%files
%license LICENSE
%doc README.md SECURITY.md
%{_datadir}/sentinux
%{_bindir}/sentinux
%{_bindir}/sentinux-gui
%{_bindir}/sentinux-tray
%{_datadir}/applications/sentinux.desktop
%{_datadir}/icons/hicolor/scalable/apps/sentinux.svg

%changelog
* Sat Jan 02 2027 Sentinux Contributors - 1.5.5-1
- Raise OSV.dev `/v1/vulns/{id}` enrichment cap (500 in Deep Scan / 120 in Standard, 16 concurrent keep-alive workers) so Deep Scan enriches 100% of matched advisories across 2,000+ packages in a few seconds
- Stop classifying un-enriched OSV advisories (`fix_available is None`) as actionable/fixable CVEs (`pkg-cve-matches` with bogus `apt-get`/`dnf` scripts) when the system package manager reports no pending upgrades
- Align CLI summaries, GTK 4 CVE badge/pills (EN/FR/ES/DE), diff engine, and AI digest counters to distinguish fixable, unfixed, and unverified CVEs accurately
- Fully localize live audit progress steps, AI connection test / model discovery status messages, and scheduler/tray desktop notifications across EN/FR/ES/DE (eliminating leftover French strings in non-French UI sessions)

* Sat Jan 02 2027 Sentinux Contributors - 1.5.4-1
- Add fail-fast `sudo` authentication pre-check (`verify_sudo_access` / `SudoAuthError`) before running audit, `sysinfo`, or `network` probes (local and SSH, CLI and GTK 4)
- Abort immediately with a localized error message (EN/FR/ES/DE) and clear the GTK 4 sudo password field when a wrong or missing sudo password is provided — preventing empty/misleading reports (e.g. false `firewall-inactive` alerts) and avoiding repeated failed sudo attempts that could trigger PAM/faillock lockouts

* Sat Jan 02 2027 Sentinux Contributors - 1.5.3-1
- Make Fedora `.rpm` package independent of Python minor ABI (`python(abi) = 3.13`) by installing pure-Python application modules under `/usr/share/sentinux` and byte-compiling with the target system's native `python3` on install — enabling seamless installation across Fedora 40, 41, 42, 43, 44, 45 (Python 3.15), and future releases (thanks to Ines W. for reporting Fedora 45 compatibility)
- Drop distro-pinned `%{?dist}` release suffix so a single signed `noarch` RPM works universally across Fedora releases and RHEL/Rocky/Alma derivatives
- Add automated multi-Fedora RPM install/run/uninstall verification (`fedora:41` and `fedora:latest`) and `python(abi)` regression guard in CI

* Fri Jan 01 2027 Sentinux Contributors - 1.5.2-1
- Add native Raspberry Pi OS (Debian 13 Trixie / Bookworm) and ARM (`aarch64` / `armv7l`) hardware inventory: `/proc/device-tree/model` & SoC detection, `vcgencmd` bootloader firmware version/date and temperature fallback, DRM GPU detection (Broadcom VideoCore, ARM Mali, Adreno, Apple Silicon), big.LITTLE `lscpu` & `/proc/cpuinfo` fallback, accurate ARM boot mode & soldered RAM notes (skipping x86 `dmidecode`/`mokutil` probes when SMBIOS/UEFI is absent)
- Fix ARM CPU vulnerability remediation in Deep Scan (`check_cpu_vulnerabilities`): never recommend x86 `intel-microcode` / `amd64-microcode` packages on `aarch64`/`arm*` hosts; recommend OS kernel/ARM firmware updates instead
- Add strictly read-only Raspberry Pi EEPROM bootloader update check (`rpi-eeprom-update`, `deep-rpi-eeprom-updates`) in Deep Scan mode alongside `fwupdmgr`
- Improve Debian 13 Trixie / Raspberry Pi OS detection (`VERSION_CODENAME` fallback when `VERSION_ID` is empty, `raspi-firmware`/`rpi-eeprom`/`firmware-brcm80211`/`libcurl4t64` OSV priority packages) and add Python 3.13 to the CI test matrix
- Add official GPG-signed APT & DNF/RPM package repository publishing workflow (GitHub Pages)

* Fri Jan 01 2027 Sentinux Contributors - 1.5.1-1
- Distinguish actionable CVEs (distro patch available) from unfixed/tracked upstream CVEs via release-scoped OSV ecosystems (`Ubuntu:24.04:LTS`, `Debian:12`, `Debian:13`, etc.) and concurrent `/v1/vulns/{id}` enrichment (real Ubuntu/Debian/CVSS severity, concise summaries, and `fixed_version` extraction)
- Stop generating ineffective `apt-get install --only-upgrade` scripts for packages already at the latest official version with no distro fix (`pkg-cve-unfixed`, informational `INFO` or `LOW` if unfixed severe, 0 false penalty); restrict `pkg-cve-matches` remediation strictly to packages with an actual available fix
- Filter out uninstalled Debian/Ubuntu `config-files` (`rc`) packages from `dpkg-query` so removed packages no longer trigger false CVE findings
- Omit dead `BACKUP_DIR` / `backup_file()` code and `/var/backups` notices from generated Bash remediation scripts when no configuration files are directly modified (`files_affected` empty), and accept `-?` as a classic help alias alongside `-h`/`--help` while keeping unknown options rejected (`exit 2`)
- Display CVE fix status (`Fix: <version>` vs `No distro fix yet`) across CLI tables, summary banners, and the GTK 4 CVEs view (EN/FR/ES/DE)
- Prevent passphrase-protected SSH keys from logging a false `error` status in Command Log during `ssh-keygen -y -P ''` checks

* Sun Dec 27 2026 Sentinux Contributors - 1.5.0-1
- Make generated Bash remediation scripts safe by default: simulate in dry-run mode without arguments (no root required) and require explicit `--apply` (or alias `--exec`) as root to perform modifications (thanks to Frédéric L. for testing and feedback)
- Retain backwards compatibility with `--dry-run`/`-n`, add `-h`/`--help`, and strictly reject unknown or conflicting CLI arguments (`exit 2`)
- Update CLI, GTK 4 GUI, localized EN/FR/ES/DE hints, and documentation to reflect safe-by-default script simulation and `--apply` / `--exec`

* Sun Dec 27 2026 Sentinux Contributors - 1.4.4-1
- Fix `tcpdump` IPv6 destination truncation, Linux `-i any` (SLL2) packet block splitting, encrypted port 443/853/TLS skipping, and binary `email_plaintext` false positives
- Preserve true max severity of network leak alerts in `build_network_findings()` instead of inflating `LOW` alerts to `HIGH`
- Recognize IPv4-mapped IPv6 loopback addresses (`::ffff:127.0.0.1`) as local rather than externally exposed
- Include explicit `security_controls` (`firewall_status`, `mac_status`, `ssh_server_listening`) in AI report digests and exact `sysctl` parameter names in `kernel-sysctl-hardening` summaries
- Resolve invoking `$SUDO_USER` home directory when running with `sudo` so workstation hygiene and `.ssh` checks audit both user and root homes with exact file paths, and skip `.env` templates and public CA/certificate `.pem` bundles in `hygiene-secret-file-perms`
- Target `dpkg --verify` on `required`/`important` and security-critical packages to avoid 120s Deep Scan timeouts, classify non-root `dmidecode` cleanly as `denied`, eliminate false Command Log `error` entries, and ignore transient ephemeral UDP ports (>= 32768) in baseline diff regressions

* Sun Dec 27 2026 Sentinux Contributors - 1.4.3-1
- Add full `iptables` and `ip6tables` firewall auditing (`iptables -S`, `ip6tables -S`, systemd services `iptables`, `ip6tables`, `ferm`, `shorewall`, `netfilter-persistent`)
- Distinguish real inbound `INPUT` filtering from Docker/NAT-only chains in both `iptables` and `nftables`
- Detect IPv4-filtered / IPv6-unfiltered dual-stack gaps (`firewall-ipv6-unfiltered`) and emit an informational `firewall-unverified-no-root` item instead of false HIGH alerts when non-root lacks CAP_NET_ADMIN

* Sun Dec 27 2026 Sentinux Contributors - 1.4.2-1
- Fix `UnicodeDecodeError` (`invalid start byte` such as Zsh `0x83` Meta bytes in `~/.zsh_history` or non-UTF-8/binary command outputs) by using `encoding="utf-8", errors="replace"` in `LocalExecutor.run()`, `scheduler.py`, and `tray.py` (Fixes #1)

* Sun Dec 27 2026 Sentinux Contributors - 1.4.1-1
- Fix Debian non-root `/usr/sbin` & `/sbin` PATH stripping in `LocalExecutor` and `SSHExecutor` so tools like `nft`, `ufw`, `iptables`, `sysctl`, `aa-status`, and `sshd` are always detected without `sudo`
- Improve `nftables` detection: prefer active firewall systemd services (`ufw`, `firewalld`, `nftables`, `netfilter-persistent`), verify `systemctl is-active nftables` without root, and emit an informational `firewall-unverified-no-root` note instead of a false HIGH alert when manual nftables rules require `sudo`
- Display the A–F security score scale and severity penalty breakdown directly in the CLI summary, GTK 4 Dashboard, and Markdown exports (EN/FR/ES/DE)

* Sat Dec 26 2026 Sentinux Contributors - 1.4.0-1
- Add native top-bar system tray indicator (`sentinux-tray` / `sentinux tray`) using pure Gio/GLib D-Bus StatusNotifierItem (`org.kde.StatusNotifierItem` + `com.canonical.dbusmenu`) with zero GTK 3 or AppIndicator3 dependency
- Automatically enable/disable the tray indicator (`sentinux-tray.service` + XDG autostart) with scheduled monitoring (`--tray` / `--no-tray` and GTK 4 Monitoring view toggle)
- Tray menu displays latest security score/grade, last report summary, next scheduled audit time, and quick shortcuts (Open latest report, Run quick audit, Run Deep Scan, Open Monitoring, Open Command Log, Refresh, Hide)
- Add `--page` deep-link support to `sentinux gui` / `sentinux-gui` with live single-instance window navigation

* Sat Dec 26 2026 Sentinux Contributors - 1.3.0-1
- Add transparent Command Execution Audit Log (`RecordingExecutor`, `sentinux log`, `--show-commands`, `show --commands`, dedicated GTK 4 Command Log view, and Markdown export table) with zero password/secret logging and multilingual denied-permission detection
- Add optional Deep Scan mode (`--deep` / `--deep-scan` and GTK 4 toggle): 100% installed package OSV.dev CVE lookup in paginated batches, `dpkg --verify` / `rpm -Va` system binary integrity check, CPU hardware vulnerability mitigations, `fwupdmgr` firmware updates, world-writable system files, `fs.suid_dumpable`, `auditd` status, and extended SUID/SGID/secret/persistence inspection

* Sat Dec 26 2026 Sentinux Contributors - 1.2.0-1
- Add Docker/Podman container security & Flatpak/Snap sandbox collector (including Docker UFW firewall bypass detection)
- Add 100% local workstation/dev hygiene & persistence collector (unencrypted SSH keys, exposed secrets, shell history secret count without recording values, /etc/ld.so.preload, suspicious cron/autostart, deleted running binaries, dangerous SUID)
- Add automatic baseline Diff between consecutive audits (Dashboard, Monitoring view, `sentinux diff`, Markdown export)
- Add lightweight scheduled monitoring via `systemd --user` timers and native Linux desktop notifications (`notify-send` + D-Bus fallback) for Ubuntu, Debian, and Fedora (`sentinux schedule` & `sentinux watch-run`)

* Sat Dec 26 2026 Sentinux Contributors - 1.1.1-1
- Simplify AI model selector in GTK 4 UI by removing the redundant text input below the searchable model dropdown

* Sat Dec 26 2026 Sentinux Contributors - 1.1.0-1
- Persist chosen AI provider and model per provider across GUI and CLI restarts (`sentinux model` + 1-click "Auto (latest)" reset in GTK 4)
- Sort dynamically discovered AI models newest-released first across OpenAI, Anthropic, Gemini, Mistral, OpenRouter, Ollama, and Custom endpoints, automatically selecting the latest released model by default

* Fri Dec 25 2026 Sentinux Contributors - 1.0.0-1
- First stable public release (v1.0.0): native Ubuntu/Debian (.deb) and Fedora (.rpm) packages, full CLI & GTK 4 desktop parity, strictly read-only AI-generated Bash scripts, encrypted local API key vault, fail-closed AI privacy guard, hardware inventory, network leak detection, known-findings triage, and EN/FR/ES/DE localization

* Fri Dec 25 2026 Sentinux Contributors - 0.4.2-1
- Full 100% CLI parity with the GTK 4 desktop UI: added `show`, `script-show`, `lang`, audit scope flags (--no-hardening/--no-packages/--no-network), custom AI auth headers, sudo/SSH password options, full sysinfo (caches/mounts/interfaces/--json), and listening ports/DNS in network

* Fri Dec 25 2026 Sentinux Contributors - 0.4.1-1
- Fix GTK 4 window minimum width (2068px -> compact responsive) so resize and maximize/fullscreen work smoothly on all laptop displays

* Fri Dec 25 2026 Sentinux Contributors - 0.4.0-1
- Strictly read-only architecture: Sentinux never alters the OS; AI generates reviewable Bash fix scripts (.sh) with built-in backups and --dry-run

* Fri Dec 25 2026 Sentinux Contributors - 0.3.1-1
- Encrypted local API key vault (libsecret OS keyring + AES-256-GCM 0600 fallback) with anti-disclosure guards

* Fri Dec 25 2026 Sentinux Contributors - 0.3.0-1
- Multilingual support (EN, FR, ES, DE) with auto system-locale detection and live GUI switcher
- Complete hardware/BIOS/CPU/RAM/Disks/GPU/Battery collector and desktop view
- Neutral GNOME/Adwaita Dark & Light theme with dynamic AI model discovery

* Fri Dec 25 2026 Sentinux Contributors - 0.2.0-1
- Native GTK 4 desktop app, server CLI, known-findings triage, strict fail-closed AI privacy scrubber
