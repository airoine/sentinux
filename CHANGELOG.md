# Changelog

Toutes les évolutions notables de **Sentinux** sont documentées dans ce fichier.

Le format suit [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/) et la numérotation [Semantic Versioning](https://semver.org/).

## [1.0.0] - 2026-12-25

Première version stable publique de **Sentinux** pour **Ubuntu, Debian et Fedora**.

### Ajouté
- **Paquets natifs Linux (zéro serveur web, zéro port ouvert)** :
  - Construction de paquets `.deb` (Ubuntu / Debian) et `.rpm` (Fedora) + installateur universel `packaging/install.sh` (`--cli-only` pour serveurs, `--uninstall`).
  - Application bureau native **GTK 4** (`sentinux-gui` / `sentinux gui`) avec lanceur `.desktop`, icône SVG, thème neutre GNOME/Adwaita Clair & Sombre, fenêtre redimensionnable librement et raccourci plein écran `F11`.
- **Parité fonctionnelle 100 % CLI ↔ GUI** :
  - Commandes CLI complètes : `audit`, `show`, `reports`, `sysinfo`, `network`, `script`, `scripts`, `script-show`, `ack`, `known`, `reset-known`, `providers`, `privacy-check`, `key-set`, `key-status`, `key-delete`, `lang`, `gui`, `version` + raccourci `latest`.
  - Prise en charge des machines locales et serveurs distants agentless via SSH (Paramiko), clés SSH, mots de passe masqués (`--ask-ssh-pass`, `--ask-sudo-pass`) et `sudo`.
- **Architecture strictement lecture seule & scripts Bash auditables** :
  - Sentinux ne modifie jamais le système automatiquement : il génère des scripts `.sh` commentés, validés contre les commandes destructrices, avec sauvegardes automatiques (`/var/backups/sentinux-*`) et mode simulation `--dry-run`.
- **Audit système & vulnérabilités multi-distributions** :
  - Détection Ubuntu / Debian (`apt`, `ufw`, `AppArmor`, `unattended-upgrades`) et Fedora (`dnf`, `firewalld`, `SELinux`, `dnf-automatic`).
  - Sondes de durcissement SSH, pare-feu, MAC, noyau (`sysctl`), permissions critiques, comptes UID 0, `sudoers`, services `systemd` risqués et recherche CVE via **OSV.dev**.
- **Inventaire matériel complet** :
  - BIOS/UEFI (fabricant, version, date), Secure Boot, TPM, CPU (modèle, cœurs/threads, fréquences, caches L1/L2/L3, virtualisation, température), RAM + barrettes `dmidecode`, disques (NVMe/SSD/HDD, chiffrement LUKS), partitions montées, GPU, interfaces réseau et santé batterie (avec export `--json`).
- **Analyse réseau entrant & sortant + détection de fuites** :
  - Ports en écoute (exposés vs localhost), connexions actives par processus/PID et chemin d'exécutable, serveurs et requêtes DNS observés, capture temporisée `tcpdump` (avec bascule automatique sur sondage de sockets) et détection de fuites sensibles en clair (avec échantillons masqués).
- **Moteur IA flexible, coffre chiffré & bouclier anti-fuite *fail-closed*** :
  - Support Ollama, serveurs locaux compatibles OpenAI (`llama.cpp`, LM Studio, vLLM), OpenAI, Anthropic, Google Gemini, Mistral AI, OpenRouter et en-têtes d'authentification personnalisés.
  - Découverte dynamique des modèles disponibles selon la clé ou le serveur configuré.
  - Stockage chiffré local des clés API (`libsecret` GNOME Keyring/KWallet avec bascule AES-256-GCM `0600`), jamais réaffichées ni exportées.
  - Scrubber multi-couches + Mode Cloud Strict + vérification indépendante *fail-closed* bloquant tout envoi si un secret résiduel est détecté.
- **Triage des failles connues (`CONNU`) & historique permanent** :
  - Validation par cible ou globale (`*`) avec motif, réinitialisation à tout moment et journal chronologique complet.
- **Multilingue natif** : anglais (`en`), français (`fr`), espagnol (`es`) et allemand (`de`), détection automatique de la langue du système et commutation à chaud.
