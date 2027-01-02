# Changelog

All notable changes to **Sentinux** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/).

## [1.5.5] - 2027-01-02

### Fixed
- **Deep Scan OSV/CVE enrichment & zero false fixable CVE alerts (`collectors/packages.py`, `diff_engine.py`, `cli.py`, `gui/app.py`, `i18n.py`, `ai/analyzer.py`)**:
  - Raised concurrent OSV.dev `/v1/vulns/{id}` advisory enrichment from 8 workers / 80 lookups to **16 keep-alive workers** and **500 lookups in Deep Scan** (`120` in Standard mode), so full-system Deep Scans auditing 2,000+ packages enrich 100% of matched advisories in ~2–3 seconds instead of stopping at 80.
  - Fixed a classification bug where any advisory beyond the enrichment cap (`fix_available=None`) was treated as actionable/fixable (`pkg-cve-matches`, `MEDIUM` penalty, ineffective `apt-get install --only-upgrade` script) even when `apt list --upgradable` / `dnf` reported zero pending updates. Unverified entries are now never promoted to `pkg-cve-matches` unless the package manager confirms an upgrade is available (or OSV explicitly reports a published `fixed_version`).
  - Aligned CLI report summaries, GTK 4 CVE navigation alert badge & localized pills (`EN/FR/ES/DE`), baseline diff CVE tracking (`diff_engine.py`), and AI digest counts (`vulnerabilities_fixable_count` / `vulnerabilities_unfixed_count`) so unverified entries are never miscounted as fixable.
- **Full i18n for live audit progress, AI test/model status & scheduler notifications (`i18n.py`, `audit_service.py`, `ai/provider.py`, `scheduler.py`)**:
  - Localized all 13 live audit progress steps (`Verifying sudo...`, `Analyzing system configuration...`, `Deep package audit...`, `Audit completed.`, etc.), AI connection test & model discovery status messages (`Connection successful (...)`, `X local Ollama model(s) detected`), and systemd scheduler/tray/desktop notification messages across **English, French, Spanish, and German** — fixing leftover French strings when using Sentinux in English, Spanish, or German.

## [1.5.4] - 2027-01-02

### Fixed
- **Fail-fast `sudo` authentication pre-check (`executors/base.py`, `audit_service.py`, `cli.py`, `gui/app.py`, `i18n.py`)**:
  - When `sudo` elevation is requested (`--sudo` or GTK 4 *Use sudo*), Sentinux now runs a single lightweight `id -u` verification probe **before** starting OS detection or any collector (both local and remote SSH, across `audit`, `sysinfo`, and `network`).
  - If the sudo password is wrong, missing (without `NOPASSWD`), or `sudo` is unavailable, Sentinux aborts immediately with a clear localized error message (EN/FR/ES/DE) and clears the GTK 4 sudo password field — **never** saving an empty/misleading report (which previously caused false `firewall-inactive` and `updates-unattended-disabled` alerts) and **never** spamming dozens of failing `sudo` calls that could trigger PAM/`faillock` account lockouts.

## [1.5.3] - 2027-01-02

### Fixed
- **Universal Fedora RPM compatibility across Python versions (including Fedora 45 / Python 3.15)**:
  - Installed pure-Python application modules under `/usr/share/sentinux` (instead of version-pinned `/usr/lib/python3.13/site-packages`) and disabled build-time Python-3.13 bytecode generation in `packaging/sentinux.spec`, eliminating the automatic `Requires: python(abi) = 3.13` lock that prevented installing on Fedora 42–45 (Python 3.14 / 3.15).
  - Added `%post` native bytecode compilation using the target host's `python3` and `%preun` `__pycache__` cleanup so upgrades and removals leave zero stray files.
  - Dropped the distro-pinned `%{?dist}` suffix (`sentinux-1.5.3-1.noarch.rpm`) and updated `packaging/build-rpm-repo.sh` to prune legacy `.fc*.noarch.rpm` packages from the DNF repository.
  - Added an explicit `python(abi)` regression guard and real multi-Fedora install/run/remove integration tests (`fedora:41` and `fedora:latest`) in CI (`.github/workflows/ci.yml`).
  - Thanks to **Ines W.** for reporting the Fedora 45 (`python(abi) = 3.15`) compatibility issue!

## [1.5.2] - 2027-01-01

### Added
- **Raspberry Pi OS (Debian 13 Trixie / Bookworm) & ARM (`aarch64` / `armv7l`) Support** *(Issue #2)*:
  - **ARM / Device Tree Hardware Inventory (`collectors/hardware.py`)**: reads `/proc/device-tree/model` and `/proc/device-tree/compatible` (e.g. Raspberry Pi 5 / Broadcom BCM2712, Pi 4 / BCM2711, Orange Pi, Rockchip, ARM64 SBCs) when SMBIOS/DMI is absent, parses `vcgencmd bootloader_version` / `vcgencmd version` for Raspberry Pi firmware version & date, recognizes ARM thermal zones (`cpu-thermal`, `soc-thermal`, `bcm2835`) with `vcgencmd measure_temp` fallback, combines big.LITTLE `lscpu` CPU model names with `/proc/cpuinfo` fallback, detects non-PCI ARM GPUs via `/sys/class/drm/card*/device/uevent` (Broadcom VideoCore VI/VII, ARM Mali, Adreno, Apple Silicon), reports `Device Tree (ARM)` / `Raspberry Pi EEPROM (ARM)` accurately instead of `Legacy BIOS`, and skips x86 `dmidecode` / `mokutil` probes when SMBIOS/UEFI is unavailable.
  - **Read-Only Raspberry Pi EEPROM Update Check (`collectors/hardening.py`)**: in Deep Scan mode (`--deep`), runs `rpi-eeprom-update` strictly read-only (never passing `-a`) alongside `fwupdmgr` to report pending Raspberry Pi 4/5 bootloader updates (`deep-rpi-eeprom-updates`).
  - **Debian 13 Trixie & Raspberry Pi OS Coverage (`collectors/os_detect.py`, `collectors/packages.py`, `ci.yml`)**: adds `VERSION_CODENAME` fallback (`trixie` → `13`, `bookworm` → `12`, `forky` → `14`) when `VERSION_ID` is omitted, adds `raspi-firmware`, `rpi-eeprom`, `firmware-brcm80211`, and `libcurl4t64` to OSV priority packages, and adds **Python 3.13** (Debian 13 Trixie) to the GitHub Actions CI matrix.
  - **Official GPG-Signed APT & DNF Repositories**: automated GitHub Pages repository publishing (`https://airoine.github.io/sentinux/`) supporting `all`, `amd64`, `arm64`, `armhf`, and `i386` for Ubuntu, Debian, Raspberry Pi OS, and Fedora.

### Fixed
- **ARM CPU Vulnerability Remediation (`collectors/hardening.py`)**: `check_cpu_vulnerabilities()` in Deep Scan no longer suggests x86-only `intel-microcode` / `amd64-microcode` packages on `aarch64` / `arm*` systems; it recommends Linux kernel and ARM firmware updates instead.
- **Clean Hardware Labels on ARM (`cli.py`, `gui/app.py`, `audit_service.py`)**: avoids duplicating vendor prefixes (e.g. `Raspberry Pi 5 Model B Rev 1.0`) and labels ARM firmware cleanly in CLI summaries, `sentinux sysinfo`, Markdown exports, and GTK 4 Hardware view.

## [1.5.1] - 2027-01-01

### Fixed
- **Actionable vs. unfixed OSV/CVE accuracy (`collectors/packages.py`, `models.py`, `diff_engine.py`)**:
  - Mapped OS releases to release-scoped OSV.dev ecosystems (`Ubuntu:24.04:LTS`, `Ubuntu:22.04:LTS`, `Debian:12`, `Debian:13`, `Rocky Linux`, `AlmaLinux`, `Red Hat`) to avoid cross-release noise and Ubuntu Pro ESM-only bleed-through on standard installs (and cleanly skip unsupported Fedora OSV batch calls where `dnf check-update --security` is authoritative).
  - Enriched matched OSV advisories via concurrent `GET /v1/vulns/{id}` lookups to retrieve real distro-native severity (Ubuntu priority, Debian security tracker urgency, CVSS v3 base score, and related CVE inheritance for USN notices), concise summaries, and published `fixed_version` ranges.
  - Separated **fixable CVEs** (`pkg-cve-matches`, with `fixed_version` published or package listed in `apt`/`dnf` upgrades) from **unfixed / upstream-tracked CVEs** (`pkg-cve-unfixed`, reported cleanly as `INFO` — or `LOW` if severe — with **no** ineffective `apt-get install --only-upgrade` script when packages are already at the latest official repository version).
  - Filtered `dpkg-query` by `${db:Status-Status} == installed` so removed packages lingering in `config-files` (`rc`) state are no longer falsely audited for CVEs.
  - Excluded unfixed informational tracker entries from triggering false regression alerts in `diff_engine.py`.
- **Clean generated Bash scripts without dead backup code & `-?` help support (`script_generator.py`)**:
  - Only emit `BACKUP_DIR` and `backup_file()` (and `/var/backups` status messages) when at least one ready remediation item modifies files (`files_affected` non-empty); package-only or command-only scripts no longer include unused `backup_file()` code or promise empty `/var/backups` directories.
  - Added accurate backup counting (`BACKUPS_DONE`) when file backups are included.
  - Accepted `-?` (properly escaped as `-\?` in Bash `case`) as a classic alias for `-h` / `--help` (`exit 0`), while preserving strict rejection (`exit 2`) of unknown options such as `-z` or `--dryrun`.
  - Thanks to **Frédéric L.** for the detailed script and OSV/CVE testing feedback.
- **Zero false `error` in Command Log for passphrase-protected SSH keys (`collectors/hygiene.py`)**:
  - Wrapped `ssh-keygen -y -P ''` in an explicit `if ... then echo unencrypted; else echo encrypted; fi` probe so encrypted SSH keys log cleanly as `ok` instead of `error`.

### Improved
- **CVE fix-status visibility in CLI & GTK 4 GUI (`cli.py`, `gui/app.py`, `i18n.py`)**:
  - Added fix-version / no-distro-fix status indicators to the CLI CVE table, CLI summary banner, and GTK 4 CVEs page (localized in EN/FR/ES/DE), and updated the CVEs navigation badge alert state to highlight actionable CVEs.

## [1.5.0] - 2026-12-27

### Changed
- **Safe-by-default Bash remediation scripts (dry-run by default; explicit `--apply` / `--exec` to modify)**:
  - Generated remediation scripts (`script_generator.py`) now run in **simulation (`DRY_RUN=1`) mode by default** when invoked without options (`bash <script>.sh`, no `sudo` required), preventing accidental system changes.
  - Applying modifications now requires an explicit **`--apply`** flag (or its alias **`--exec`**) as `root` (`sudo bash <script>.sh --apply`).
  - Preserved backwards compatibility with `--dry-run` / `-n`, added `-h` / `--help` usage output, and added strict argument validation that rejects unknown options (e.g. typos like `--dryrun`) or conflicting flags (`--apply --dry-run`) with exit code `2` without touching the system.
  - Updated CLI output panels, GTK 4 script dialogs, safety disclaimers, localized strings (EN/FR/ES/DE), and `README.md` examples accordingly.
  - Thanks to **Frédéric L.** for testing Sentinux and suggesting this safer dry-run-by-default workflow.

## [1.4.4] - 2026-12-27

### Fixed
- **IPv6 `tcpdump` parsing & plaintext leak false positives (`collectors/network.py`)**:
  - Fixed `parse_tcpdump_capture()` block splitting to handle Linux `-i any` (SLL2) headers (`<iface> In|Out IP|IP6 ...`) in addition to classic `tcpdump` lines.
  - Fixed IPv6 endpoint regex so destinations are no longer truncated at the first colon (`2001`), enabling accurate port extraction (`_extract_tcpdump_port()`) and proper skipping of always-encrypted / binary control ports (`443`, `22`, `853`, `465`, `636`, `993`, `995`, `8443`, `1194`, `51820`, `53`, `5353`, `123`) during plaintext payload scanning.
  - Filtered `tcpdump -A` binary noise in `email_plaintext` matching (`_is_plausible_plaintext_email()`) and scanned only packet payload lines (excluding header lines).
  - Fixed `build_network_findings()` severity aggregation to reflect the true highest severity of detected leak alerts (`LOW` for email-only alerts instead of inflating them to `HIGH`).
- **IPv4-mapped IPv6 loopback detection (`collectors/network.py`)**:
  - Unwrapped IPv4-mapped IPv6 addresses (`::ffff:127.0.0.1`) in `_is_exposed_bind()` and `_is_private_or_local_ip()` so dual-stack localhost services are no longer flagged as externally exposed.
- **Accurate AI security control context & sysctl summary (`ai/analyzer.py`, `audit_service.py`, `collectors/hardening.py`)**:
  - Added an explicit `security_controls` block (`firewall_tool`, `firewall_status`, `mac_system`, `mac_status`, `ssh_server_listening`) to the AI report digest and prompt guidance so AI summaries no longer recommend enabling an already active firewall or warn about SSH lockout when no SSH server is listening.
  - Included exact non-compliant `sysctl` parameter names in `kernel-sysctl-hardening` summaries so they remain visible in Strict Cloud AI mode.
- **Invoking user `$HOME` resolution under `sudo` & secret file filtering (`collectors/hygiene.py`, `collectors/hardening.py`)**:
  - Under `sudo` (where `$HOME` resets to `/root`), workstation hygiene and `.ssh` permission checks now resolve `$SUDO_USER`'s real home directory and audit both the invoking user's home and `/root` (SSH keys, credential files, `.env`/`.pem`/`.key`, shell histories with exact file paths, `crontab -u <user>`, autostart, and `systemd --user` units).
  - Filtered out non-secret `.env` templates (`.env.example`, `.env.sample`, `.env.template`, `.env.dist`) and public certificate / CA bundle `.pem` files (e.g. `ca-bundle.pem` or `.pem` files without `PRIVATE KEY`) from `hygiene-secret-file-perms`.
- **Fast Deep Scan `dpkg --verify`, clean Command Log statuses & noise-free Diff (`collectors/packages.py`, `collectors/os_detect.py`, `collectors/hardware.py`, `executors/base.py`, `diff_engine.py`, `cli.py`, `gui/app.py`)**:
  - Targeted `dpkg --verify` on all `required`/`important` system packages plus installed security-critical packages (~3–5s instead of timing out at 120s on 2,000+ desktop packages).
  - Logged `RecordingExecutor.command_exists()` probes as `kind="command_exists"` (`empty` / `not installed`), preserved `dmidecode` permission-denied stderr so non-root runs classify it cleanly as `denied` instead of `error`, and added `; true` / `|| true` to optional existence checks.
  - Excluded transient ephemeral UDP sockets (port ≥ 32768, e.g. browser QUIC/WebRTC and mDNS ephemeral ports) from baseline port-drift regressions in `diff_engine.py` while continuing to track all TCP ports and fixed UDP services (< 32768).

## [1.4.3] - 2026-12-27

### Added & Improved
- **Full `iptables`, `ip6tables` & real inbound firewall filtering**:
  - `detect_os()` and `check_firewall()` now detect active `iptables`, `ip6tables`, `netfilter-persistent`, `ferm`, and `shorewall` systemd services without requiring `sudo`.
  - Added `parse_iptables_rules()` (`iptables -S` / `ip6tables -S`) and `parse_nft_ruleset_inbound()` (`nft list ruleset`) to verify real inbound `INPUT` filtering instead of mistaking Docker/NAT-only chains (`-P INPUT ACCEPT`) for an active host firewall.
  - Added `firewall-ipv6-unfiltered` (`MEDIUM`) detection when IPv4 is filtered via `iptables` while IPv6 remains wide open in `ip6tables`, complete with a safe read-only Bash remediation script.
  - Improved non-root transparency: when `iptables` is installed with no active systemd unit and kernel rule inspection fails due to permissions, Sentinux emits an informational `firewall-unverified-no-root` note (0 penalty) instead of a false `HIGH` alert.

## [1.4.2] - 2026-12-27

### Fixed
- **Non-UTF-8 / binary subprocess output decoding (Fixes #1)**:
  - Replaced strict `text=True` decoding with `encoding="utf-8", errors="replace"` in `LocalExecutor.run()`, `scheduler.py`, and `tray.py`.
  - Prevents `UnicodeDecodeError` (`'utf-8' codec can't decode byte 0x83: invalid start byte`) when local audit probes encounter Zsh metafied bytes (`0x83`) in `~/.zsh_history`, Latin-1 characters in shell history or cron files, or raw binary bytes in `tcpdump` captures.

## [1.4.1] - 2026-12-27

### Fixed
- **Debian non-root `PATH` & `nftables` firewall detection**:
  - `LocalExecutor` and `SSHExecutor` now ensure `/usr/local/sbin:/usr/sbin:/sbin` is always included in `PATH` inside login shells (preventing Debian non-root `/etc/profile` from hiding `nft`, `ufw`, `iptables`, `sysctl`, `aa-status`, `sshd`, `tcpdump`, and `dmidecode`).
  - `detect_os()` now prioritizes actively running firewall services (`ufw`, `firewalld`, `nftables`, `netfilter-persistent`) over inactive installed binaries.
  - `check_firewall()` now checks `systemctl is-active nftables` / `netfilter-persistent` without requiring root; if `nftables` is installed with manual rules and `nft list ruleset` fails with permission denied without `sudo`, Sentinux reports an informational `firewall-unverified-no-root` item (0 penalty) instead of a false `HIGH` inactive-firewall alert.

### Added
- **Visible Security Score Scale & Penalty Legend**:
  - Displays the A–F grade scale (`A 90–100 · B 75–89 · C 60–74 · D 40–59 · F <40`) and severity penalties (`CRIT -25 · HIGH -12 · MED -6 · LOW -2 · KNOWN 0`) directly below the score in the CLI summary, GTK 4 Dashboard, and Markdown reports (localized in EN/FR/ES/DE).

## [1.4.0] - 2026-12-26

### Added
- **Native Top-Bar System Tray Indicator (`tray.py`, `sentinux-tray`, `sentinux tray`)**:
  - Implemented directly over **Gio / GLib D-Bus (`org.kde.StatusNotifierItem` + `com.canonical.dbusmenu`)** with **zero GTK 3 or `libayatana-appindicator` dependency** — works out-of-the-box on Ubuntu (GNOME AppIndicators), KDE Plasma, XFCE, Cinnamon, MATE, LXQt, and Waybar/Sway/Hyprland, and on vanilla Fedora/Debian GNOME when `gnome-shell-extension-appindicator` is enabled.
  - Displays the latest security score/grade (with regression alert status), last report timestamp & critical/high count, next scheduled audit trigger time, and 1-click shortcuts: **Open latest report**, **Run quick audit now**, **Run Deep Scan now**, **Open Monitoring & Schedule**, **Open Command Log**, **Refresh status**, and **Hide top-bar icon**.
  - Automatically enabled/stopped alongside scheduled monitoring (`sentinux-tray.service` + `~/.config/autostart/sentinux-tray.desktop`), configurable via `sentinux schedule enable --tray / --no-tray`, `sentinux tray --status|--enable|--stop`, and the new checkbox & live compatibility banner in the GTK 4 *Monitoring & Diff* view.
- **Direct GTK 4 Page Deep-Linking (`sentinux gui --page <view>`)**:
  - Clicking tray shortcuts opens or focuses the single-instance GTK 4 window directly on the target view (`dashboard`, `monitoring`, `log`, etc.) and automatically loads any newly saved report.

## [1.3.0] - 2026-12-26

### Added
- **Transparent Command Execution Audit Log (`executors/base.py`, `sentinux log`, GTK 4 *Command Log* view)**:
  - Wraps every audit executor (`LocalExecutor`, `SSHExecutor`) in a transparent `RecordingExecutor` that records every executed shell command, file inspection, existence test, and OSV.dev API batch — along with its phase, duration (ms), line count, `sudo` flag, and status (`ok`, `empty`, `denied`, `error`, `timeout`).
  - Recognizes localized permission-denied messages (EN, FR, ES, DE) and clearly explains which checks require `sudo`.
  - **Zero secret recording**: never stores `sudo`/SSH passwords, API keys, or raw `stdout`; defensively strips inline secrets and is strictly excluded from all AI payloads.
  - Accessible via the new **Command Log** view in the GTK 4 desktop app (KPIs, OSV package coverage pill, status filters, live search, 1-click copy), `sentinux log [latest|ID]` (with `--phase`, `--status`, `--search`, `--json`), `sentinux audit --show-commands`, `sentinux show --commands`, and exported Markdown reports.
- **Optional Deep Scan Mode (`--deep` / `--deep-scan`, `watch-run --deep`, GTK 4 toggle)**:
  - **100% installed package CVE lookup**: queries **OSV.dev** across every installed APT/DNF package in paginated batches of 200 (instead of capping at 60 prioritized packages in Standard mode).
  - **System file integrity verification**: runs `dpkg --verify` (Ubuntu/Debian) or `rpm -Va` (Fedora) to flag modified system binaries and libraries while ignoring normal admin config edits.
  - **Deep hardening & hardware probes**: inspects Linux kernel CPU hardware vulnerability mitigations (`/sys/devices/system/cpu/vulnerabilities/*`), pending BIOS/UEFI/device firmware updates via `fwupdmgr`, world-writable system files/directories (`/etc`, `/usr/local`, `/opt`, `/var/www`), `fs.suid_dumpable`, and `auditd` status.
  - **Extended workstation hygiene & persistence**: expands `.env`/`.pem`/`.key` permission scanning to depth 5 (skipping caches/venvs), inspects 5,000 shell history lines locally (counts only, zero values recorded), audits system cron & `/etc/systemd/system` units, and runs an extended SUID/SGID sweep.

## [1.2.0] - 2026-12-26

### Added
- **Docker / Podman & Desktop Sandbox Auditing** (`collectors/containers.py`):
  - Detects the classic **Docker UFW/firewall bypass** (`0.0.0.0` host port bindings bypassing UFW rules), `--privileged` containers, mounted `docker.sock`/`podman.sock`, dangerous kernel capabilities (`SYS_ADMIN`, `NET_ADMIN`, `SYS_PTRACE`), shared host namespaces, root containers, and `docker` group members.
  - Audits **Flatpak** (`--filesystem=host`, `devices=all`, `system-bus`) and **Snap** (`classic` confinement) sandboxes across Ubuntu, Debian, and Fedora.
- **Workstation & Developer Hygiene + Persistence Auditing** (`collectors/hygiene.py`, 100% local, zero secret values stored):
  - Flags SSH private keys without a passphrase, overly permissive key modes, and weak legacy algorithms (DSA / RSA < 2048).
  - Audits permissions on sensitive credential files (`.aws/credentials`, `.kube/config`, `.netrc`, `.npmrc`, `.pypirc`, `.pgpass`, `.docker/config.json`, `.git-credentials`, `.env`) and counts potential secret leaks in shell history without recording any secret values.
  - Checks `/etc/ld.so.preload`, suspicious persistence in `cron`/`autostart`/`systemd --user`, processes running from deleted binaries in `/tmp`/`/dev/shm`/`/home`, and dangerous GTFOBin SUID binaries.
- **Automatic Baseline Diff (`diff_engine.py`, `sentinux diff`)**:
  - Automatically compares every new audit with the previous report for the same target — tracking score delta, new findings, resolved findings, severity escalations, newly exposed ports, and newly detected CVEs (surfaced on the GTK 4 Dashboard, the new *Monitoring & Diff* view, CLI `sentinux diff`, and Markdown exports).
- **Lightweight Scheduled Monitoring & Native Desktop Notifications (`scheduler.py`, `sentinux schedule`, `sentinux watch-run`)**:
  - Cross-distro **`systemd --user` timers** (`hourly`, `daily`, `weekly`, or custom `OnCalendar`) with zero always-on daemon and zero root required, working uniformly on Ubuntu, Debian, and Fedora.
  - Native freedesktop desktop notifications via `notify-send` (`libnotify`) with automatic `gdbus` (`org.freedesktop.Notifications`) fallback, configurable to alert only on security regressions, plus 1-click *Test notification* and *Run background check now* in the GTK 4 GUI.

## [1.1.1] - 2026-12-26

### Changed
- Removed the redundant text entry below the AI model dropdown in the GTK 4 desktop UI: selecting a model directly from the searchable dropdown now exclusively determines and persists the active AI model.

## [1.1.0] - 2026-12-26

### Added
- **Persistent default AI model & provider across launches**: choosing an AI model in the GTK 4 dropdown/entry or via CLI (`--ai-model` / `sentinux model <provider> <model>`) saves it in `~/.sentinux/ui_prefs.json` (zero secrets stored) so it is automatically restored on next launch.
- **Automatic latest-released model selection**: `list_available_models()` now sorts models **newest released first** across OpenAI (`created` timestamp + version), Anthropic (`created_at` + version), Google Gemini (dynamic semantic version + release date), Mistral, OpenRouter, Ollama (`modified_at`), and Custom endpoints. When no model is pinned for a provider, Sentinux automatically selects the latest released model (`models[0]`).
- **One-click reset to auto-latest**: added an **Auto (latest)** button in the GTK 4 UI (EN/FR/ES/DE) and `sentinux model [provider] --reset` in the CLI to clear a pinned model and return to automatic latest-release selection.

### Fixed
- Fixed GTK 4 left navigation rail width (`hexpand=False`) so the sidebar stays compact (246 px) instead of stretching proportionally on wide displays.

## [1.0.0] - 2026-12-25

First stable public release of **Sentinux** for **Ubuntu, Debian, and Fedora**.

### Added
- **Native Linux packaging (zero web server, zero open HTTP ports)**:
  - Native `.deb` (Ubuntu / Debian) and `.rpm` (Fedora) package builders plus universal `packaging/install.sh` (`--cli-only` for headless servers, `--uninstall`).
  - Native **GTK 4** desktop application (`sentinux-gui` / `sentinux gui`) with `.desktop` launcher, SVG icon, neutral GNOME Adwaita Dark & Light themes, freely resizable responsive layout, and `F11` fullscreen shortcut.
- **100% CLI ↔ GUI feature parity**:
  - Complete CLI command set: `audit`, `show`, `reports`, `sysinfo`, `network`, `script`, `scripts`, `script-show`, `ack`, `known`, `reset-known`, `providers`, `privacy-check`, `key-set`, `key-status`, `key-delete`, `lang`, `gui`, `version`, plus `latest` shortcut support.
  - Supports local workstations and agentless remote Linux servers over SSH (Paramiko) with SSH keys, masked password prompts (`--ask-ssh-pass`, `--ask-sudo-pass`), and `sudo`.
- **Strictly read-only architecture & auditable Bash fix scripts**:
  - Sentinux never modifies your system directly: it generates commented `.sh` remediation scripts vetted against destructive commands, with automatic config backups (`/var/backups/sentinux-*`) and `--dry-run` simulation mode.
- **Multi-distro hardening & vulnerability auditing**:
  - Detects Ubuntu / Debian (`apt`, `ufw`, `AppArmor`, `unattended-upgrades`) and Fedora (`dnf`, `firewalld`, `SELinux`, `dnf-automatic`).
  - Hardening probes for SSH, firewall, MAC, kernel (`sysctl`), critical file permissions, UID 0 accounts, `sudoers`, risky `systemd` services, and CVE lookups via **OSV.dev**.
- **Complete PC & server hardware inventory**:
  - BIOS/UEFI (vendor, version, date), Secure Boot, TPM, CPU (model, cores/threads, frequencies, L1/L2/L3 caches, virtualization, temperature), RAM + `dmidecode` DIMM sticks, storage drives (NVMe/SSD/HDD, LUKS encryption), mounted filesystems, GPUs, network interfaces, and battery health (with `--json` export).
- **Inbound & outbound network analysis + cleartext leak detection**:
  - Listening ports (exposed vs. localhost), active connections mapped to process/PID and executable path, configured DNS servers and observed DNS queries, timed `tcpdump` capture (with automatic socket-polling fallback), and cleartext sensitive data leak detection with redacted samples.
- **Pluggable AI engine, encrypted API key vault & fail-closed privacy shield**:
  - Supports Ollama, local OpenAI-compatible servers (`llama.cpp`, LM Studio, vLLM), OpenAI, Anthropic, Google Gemini, Mistral AI, OpenRouter, and custom HTTP auth headers/schemes.
  - Dynamic model discovery queried directly from the configured provider.
  - Encrypted local API key storage (`libsecret` OS keyring with AES-256-GCM `0600` fallback), never revealed or exportable.
  - Multi-layer privacy scrubber + Strict Cloud Mode + independent fail-closed guard blocking any AI request if residual secrets are detected.
- **Known findings triage (`KNOWN`) & permanent audit trail**:
  - Per-target or global (`*`) acknowledgement with justification, instant reset, and full chronological history.
- **Native multilingual UI**:
  - English (`en`), French (`fr`), Spanish (`es`), and German (`de`) with automatic system locale detection and live switching.
