# Security Policy — Sentinux

## Supported Versions

Security fixes are released on the latest `1.x` minor/patch version:

| Version | Supported |
|---|---|
| `1.4.x` (latest) | Yes |
| `< 1.4.0` | Please upgrade to the latest release |

## Defensive Design Principles

1. **Zero Open Network Ports & Zero Web Server**: Sentinux runs exclusively as a native CLI (`sentinux`) and a native GTK 4 desktop application (`sentinux-gui`) with an optional D-Bus top-bar tray icon (`sentinux-tray`). It never starts a local HTTP server or opens any listening port.
2. **Strictly Read-Only (Zero System Modifications)**: Sentinux **never modifies** configuration files, firewall rules, services, or packages on your PC or server. To remediate issues, the configured AI (or built-in offline templates) generates a commented **Bash script (`.sh`)** with automatic backups (`/var/backups/sentinux-*`) and a `--dry-run` simulation mode so the administrator reviews and runs every command manually.
3. **Strict Validation of AI-Proposed Commands**: Every command proposed by an LLM is vetted through `sentinux.safety.validate_command_list()`, which blocks destructive operations (`rm -rf /`, `mkfs`, raw `dd`, `curl | bash`, `shutdown`, etc.) before inclusion in any generated script.
4. **Fail-Closed AI Anti-Leak Shield** (`sentinux.ai.scrubber` + `sentinux.ai.provider`):
   - **Multi-layer redaction**: strips PEM private keys, `/etc/shadow` password hashes, SSH keys, URLs with embedded credentials, cloud/service API keys (OpenAI, Anthropic, AWS, GitHub, GitLab, Google, Stripe, Slack, HuggingFace, plus every key stored in your local Sentinux vault), JWT tokens, HTTP `Authorization`/`Cookie` headers, `password`/`secret`/`token` assignments, email addresses, `/home/<user>` paths, IPv4/IPv6 addresses, MAC addresses, IBANs, Luhn-valid credit card numbers, and unknown high-entropy secrets (Shannon entropy).
   - **Strict Cloud Mode enabled by default**: raw `evidence` config snippets and local DNS query domains are omitted from cloud AI payloads.
   - **Independent fail-closed gate** directly inside `AIClient.chat()`: if any residual secret pattern survives, the outbound cloud request is **aborted** (`AIPrivacyBlockError`).
   - **Full pre-send transparency**: `sentinux privacy-check latest` and the *AI Privacy & Scripts* desktop view display the exact scrubbed JSON payload allowed to leave for AI.
5. **Encrypted Local API Key Storage** (`sentinux.secrets_vault`):
   - On desktop Linux, API keys are stored inside the OS encrypted Secret Service (**`libsecret`**: GNOME Keyring / KWallet).
   - On headless servers without a desktop keyring, Sentinux falls back automatically to an **AES-256-GCM encrypted local vault** (`~/.sentinux/vault.enc`, file mode `0600`, directory `0700`, key derived via PBKDF2-HMAC-SHA256 with 600,000 iterations bound to the local machine ID and user UID).
   - **Non-disclosure**: no CLI command and no GUI control ever displays or exports a stored key; the password entry clears immediately after saving; stored keys are automatically scrubbed from prompts, error messages, and logs.
   - *OS trust boundary note*: on Linux, any process running under your active user account (or `root`) inherits your session permissions; always lock your screen when leaving your workstation unattended.
6. **Transparent Command Execution Log** (`RecordingExecutor` / `sentinux log`): every read-only shell command, file read, existence check, and optional OSV.dev API query executed during an audit (Standard or `--deep`) is logged locally with duration and status — **without ever recording passwords, API keys, or raw `stdout`**, and strictly excluded from all AI payloads.
7. **Zero Telemetry & 100% Offline Air-Gapped Mode**: Sentinux contains zero analytics, zero tracking, and zero phone-home behavior. Running `sentinux audit --ai-provider none --no-cve` (or pairing with a local Ollama server) emits **zero outbound Internet requests**.
8. **Built-In Backups in Generated Remediation Scripts**: every generated `.sh` script includes `backup_file()` to archive target files into `/var/backups/sentinux-<timestamp>/` prior to changes, along with `--dry-run` preview mode.

## Reporting a Vulnerability

Please use GitHub **[Security Advisories](https://github.com/airoine/sentinux/security/advisories)** to privately report any security issue (AI scrubber bypass, secret disclosure, command injection, privilege escalation, etc.).

Please include reproduction steps, affected Sentinux version, Linux distribution, and impact assessment. We aim to acknowledge reports promptly and release fixes as quickly as possible.
