# Contribuer à Sentinux

Les contributions sont les bienvenues ! Voici quelques pistes faciles pour commencer :

## Idées de contributions
- Nouvelles sondes de durcissement dans `src/sentinux/collectors/hardening.py` (Docker, Podman, Fail2ban, Chrony/NTP, chiffrement LUKS, `auditd`).
- Support de nouvelles distributions (Arch Linux, openSUSE, Alpine) dans `os_detect.py` et `packages.py`.
- Enrichissement de l'analyse réseau (détection eBPF, réputation IP/ASN locale, export PCAP sécurisé).
- Nouvelles langues d'interface dans `src/sentinux/i18n.py` (EN, FR, ES et DE sont déjà intégrés — italien, portugais, néerlandais, etc. bienvenus).

## Flux de contribution
1. Forkez le dépôt et créez une branche (`git checkout -b feat/ma-sonde`).
2. Installez l'environnement de dev : `uv sync --extra dev`.
3. Ajoutez des tests unitaires dans `tests/`.
4. Vérifiez que tout passe :
   ```bash
   uv run ruff check src tests
   uv run pytest -v
   ```
5. Ouvrez une Pull Request claire en décrivant l'impact et les garde-fous de sécurité.
