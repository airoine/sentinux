# Contributing to Sentinux

Contributions of all kinds — bug reports, new security probes, distribution support, translations, and documentation improvements — are very welcome!

## Contribution Ideas
- **New hardening & posture probes** in `src/sentinux/collectors/` (e.g., Fail2ban, Chrony/NTP time sync, WireGuard/VPN configuration, USBGuard, PAM password policies, LUKS keyslot hardening).
- **Additional Linux distributions** in `os_detect.py` and `packages.py` (Arch Linux / `pacman`, openSUSE / `zypper`, Alpine / `apk`).
- **Network analysis enhancements** in `src/sentinux/collectors/network.py` (eBPF socket tracing, local IP/ASN reputation checks, sanitized PCAP export).
- **New UI languages** in `src/sentinux/i18n.py` (English, French, Spanish, and German are built in — Italian, Portuguese, Dutch, Polish, etc. are welcome).
- **Packaging & desktop integration** (`.deb`, `.rpm`, Flatpak/AppImage exploration, desktop tray refinements across Wayland compositors).

## Development Workflow
1. Fork the repository and create a feature branch:
   ```bash
   git checkout -b feat/my-probe
   ```
2. Install the development environment:
   ```bash
   uv sync --extra dev
   ```
3. Keep all audit collectors **strictly read-only** and ensure any proposed remediation commands pass `sentinux.safety.validate_command_list()`.
4. Add or update unit tests in `tests/` (note: keep `src/sentinux/cli.py` compatible with Ubuntu's system `python3-typer 0.9.0` — do not add `from __future__ import annotations` in `cli.py`).
5. Verify linting and the full test suite before opening your PR:
   ```bash
   uv run ruff check src tests
   uv run pytest -v
   ```
6. Open a clear Pull Request describing the motivation, security guardrails, and test coverage.

## License
By contributing to Sentinux, you agree that your contributions will be licensed under the **GNU General Public License v3.0 (GPLv3)** ([LICENSE](LICENSE)).
