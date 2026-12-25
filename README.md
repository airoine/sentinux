# 🛡️ Sentinux

[![Release](https://img.shields.io/github/v/release/airoine/sentinux?style=flat-square&color=3584e4)](https://github.com/airoine/sentinux/releases)
[![CI & Packaging](https://img.shields.io/github/actions/workflow/status/airoine/sentinux/ci.yml?branch=main&style=flat-square&label=CI)](https://github.com/airoine/sentinux/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776ab?style=flat-square)](https://www.python.org/)
[![Distributions](https://img.shields.io/badge/Linux-Ubuntu%20%7C%20Debian%20%7C%20Fedora-26a269?style=flat-square)](https://github.com/airoine/sentinux)
[![License: MIT](https://img.shields.io/badge/license-MIT-informational?style=flat-square)](LICENSE)

**Auditeur et assistant de sécurité Linux natif (Ubuntu · Debian · Fedora) — Paquet local `.deb` / `.rpm`, CLI complète serveur + application bureau GTK 4, analyse réseau entrant/sortant, inventaire matériel et bouclier anti-fuite IA.**

Sentinux s'installe **directement sur votre machine** (aucun serveur web local, zéro port HTTP ouvert) :
- **Sur un serveur** : lancez `sentinux` en ligne de commande (aucune dépendance graphique requise, parité fonctionnelle 100 % avec l'interface bureau).
- **Sur votre PC local** : ouvrez **Sentinux** directement depuis le menu Applications de votre bureau GNOME / KDE / XFCE (`sentinux-gui` ou `sentinux gui`), pour auditer votre PC local ou piloter vos serveurs distants en SSH sans agent.

---

> [!CAUTION]
> **Avertissement risques système :** Sentinux fonctionne **strictement en lecture seule** et ne modifie jamais votre système automatiquement. Cependant, certaines sondes d'analyse approfondie (capture réseau, lecture privilégiée) sollicitent le système, et l'exécution manuelle des scripts de correction `.sh` générés (SSH, pare-feu, noyau `sysctl`, paquets) **peut perturber des services, couper l'accès SSH distant ou déstabiliser la machine**. Effectuez toujours une sauvegarde préalable (Timeshift, snapshot VM/VPS), relisez le script généré et lancez d'abord `sudo bash <script>.sh --dry-run`.

---

## ✨ Fonctionnalités principales

- **Strictement lecture seule & scripts Bash auditables** : Sentinux ne modifie **jamais** votre PC ni vos serveurs. Cochez les problèmes détectés pour que l'IA (ou les modèles intégrés hors-ligne) génère un **script `.sh` lisible, commenté et vérifié contre les commandes destructrices**, avec sauvegardes automatiques (`/var/backups/sentinux-*`) et mode `--dry-run` intégrés : c'est l'administrateur qui le relit et l'exécute en sachant exactement ce qu'il fait.
- **Multilingue natif (EN / FR / ES / DE)** : langue du système détectée automatiquement par défaut, commutable à chaud dans l'interface GTK 4, persistante en CLI (`sentinux lang`) et transmise à l'IA.
- **Inventaire matériel & PC complet** : BIOS/UEFI (version & date), Secure Boot, TPM, CPU (fréquences, caches L1/L2/L3, virtualisation, température), RAM & barrettes (`dmidecode`), disques (NVMe/SSD/HDD, chiffrement LUKS), partitions montées, GPU, interfaces réseau matérielles et batterie (`sentinux sysinfo` + écran dédié).
- **Paquet local natif Debian/Ubuntu (`.deb`) et Fedora (`.rpm`)** : CLI légère sur serveur (`--no-install-recommends`), application bureau native **GTK 4** (thème neutre GNOME Clair/Sombre, raccourci plein écran `F11`) + lanceur `.desktop` + icône sur poste de travail.
- **Audit multi-distributions (Local & SSH sans agent)** :
  - **Ubuntu / Debian** : `apt`, `dpkg`, `ufw`, `AppArmor`, `unattended-upgrades`.
  - **Fedora** : `dnf`, `rpm`, `firewalld`, `SELinux`, `dnf-automatic`.
  - **Durcissement complet** : SSH, pare-feu, MAC, noyau (`sysctl`), permissions critiques (`/etc/shadow`, `~/.ssh`), comptes UID 0, `sudoers`, services `systemd` risqués et vulnérabilités CVE via **OSV.dev**.
- **Analyse réseau entrant & sortant + détection de fuites** :
  - Ports exposés (`0.0.0.0` vs `localhost`), connexions actives par processus/PID + chemin d'exécutable (`/proc/<pid>/exe`), capture `tcpdump` (avec bascule automatique sur échantillonnage de sockets), requêtes DNS et détection de **données sensibles en clair** (clés API, jetons `Authorization`, mots de passe, clés privées, cartes bancaires Luhn) avec masquage systématique.
- **Moteur IA interchangeable + découverte dynamique des modèles** :
  - **IA 100 % locale** : Ollama (détection auto des modèles), `llama.cpp`, LM Studio, vLLM.
  - **Opérateurs Cloud** : OpenAI, Anthropic (Claude), Google Gemini, Mistral AI, OpenRouter, ou endpoint personnalisé avec clé API et en-tête d'auth custom.
  - Liste automatiquement les modèles disponibles auprès du fournisseur sélectionné selon la clé saisie.
- **Coffre chiffré pour clés API + Bouclier Anti-Fuite IA *Fail-Closed*** :
  - Clés API stockées localement dans le trousseau système (`libsecret` : GNOME Keyring / KWallet) ou un coffre local **AES-256-GCM** (`~/.sentinux/vault.enc`, `chmod 600`), **jamais réaffichées ni exportées**.
  - Avant tout envoi vers une IA, Sentinux masque clés privées PEM, hachages `/etc/shadow`, clés SSH, URLs/mots de passe, clés API (y compris vos propres clés enregistrées), JWT, cookies, e-mails, `/home/<user>`, IP/MAC, IBAN, cartes bancaires et chaînes à haute entropie, puis applique une **vérification indépendante *fail-closed*** qui bloque l'envoi si un secret subsiste.
  - **Mode Cloud Strict** (activé par défaut) : n'envoie ni preuves brutes ni domaines DNS locaux aux IA en ligne, avec aperçu transparent (`sentinux privacy-check` et onglet *Confidentialité IA*).
- **Triage des failles connues (`CONNU`) & Historique persistant** :
  - Validez une faille/observation connue comme non critique avec un motif (par machine ou global `*`) : elle reste visible lors des prochains audits avec le flag **`CONNU`** (pénalité 0).
  - Réinitialisez-la à tout moment pour qu'elle soit retraitée normalement, tout en conservant un **historique complet** des validations et réinitialisations.

---

## 📦 Installation locale (Ubuntu · Debian · Fedora)

### Option 1 — Télécharger le paquet depuis GitHub Releases (recommandé)
Téléchargez le paquet `.deb` ou `.rpm` depuis la page [GitHub Releases](https://github.com/airoine/sentinux/releases) :

```bash
# Ubuntu / Debian (poste bureau : CLI + application GTK 4 + icône menu) :
sudo apt install ./sentinux_1.0.0_all.deb

# Ubuntu / Debian (serveur headless : CLI uniquement) :
sudo apt install --no-install-recommends ./sentinux_1.0.0_all.deb

# Fedora Workstation (CLI + GTK 4 + icône menu) :
sudo dnf install ./sentinux-1.0.0-1.*.noarch.rpm

# Fedora Server (CLI uniquement) :
sudo dnf install --setopt=install_weak_deps=False ./sentinux-1.0.0-1.*.noarch.rpm
```

### Option 2 — Construire le paquet localement depuis les sources
```bash
git clone https://github.com/airoine/sentinux.git
cd sentinux

# Paquet .deb (Ubuntu / Debian)
./packaging/build-deb.sh
sudo apt install ./dist/sentinux_1.0.0_all.deb

# Paquet .rpm (Fedora)
sudo dnf install rpm-build desktop-file-utils python3-devel
./packaging/build-rpm.sh
sudo dnf install ./dist/sentinux-1.0.0-1.*.noarch.rpm
```

### Option 3 — Script d'installation universel
```bash
sudo ./packaging/install.sh              # Poste bureau (CLI + GTK 4 + lanceur)
sudo ./packaging/install.sh --cli-only   # Serveur (CLI uniquement)
sudo ./packaging/install.sh --uninstall  # Désinstallation propre
```

---

## 💻 Utilisation

### Sur votre PC bureau (application native GTK 4)
Ouvrez **Sentinux** depuis le menu **Applications → Système / Sécurité**, ou exécutez :
```bash
sentinux-gui
# ou :
sentinux gui
```

### Sur un serveur ou dans le terminal (CLI)
```bash
# Audit local avec IA Ollama locale + génération d'un script de correction (.sh) non exécuté
sentinux audit --ai-provider ollama --network-capture 10 --output-script ~/sentinux-fix.sh

# Audit d'un serveur distant Ubuntu/Debian/Fedora via SSH + API Cloud (Mode Cloud Strict actif)
sentinux key-set gemini
sentinux audit --ssh ubuntu@192.168.1.50 --ssh-key ~/.ssh/id_ed25519 --sudo --ask-sudo-pass --ai-provider gemini

# Consulter un rapport existant (filtrage par sévérité, recherche, CVE, réseau, matériel, export Markdown)
sentinux reports
sentinux show latest --severity high --search ssh --details
sentinux show latest --all --export-md ~/rapport-securite.md

# Générer ou relire un script de correction commenté (strictement lecture seule)
sentinux script latest --all --ai-provider ollama --output ~/fix-serveur.sh
sudo bash ~/fix-serveur.sh --dry-run   # Simulation par l'admin avant exécution réelle
sentinux scripts                       # Lister les scripts déjà générés
sentinux script-show latest            # Relire le dernier script généré

# Vérifier exactement ce qui serait envoyé à une IA (et tous les secrets masqués)
sentinux privacy-check latest --ai-provider openai

# Afficher toutes les caractéristiques matérielles (BIOS, CPU, RAM, disques, montages, GPU, réseau, batterie)
sentinux sysinfo --sudo
sentinux sysinfo --json

# Analyse réseau entrant/sortant dédiée (ports ouverts, connexions, DNS, fuites en clair)
sentinux network --duration 15 --sudo

# Valider une faille en statut CONNU, voir l'historique ou réinitialiser
sentinux ack latest service-avahi-daemon-service --reason "mDNS utile sur mon LAN"
sentinux known --history
sentinux reset-known service-avahi-daemon-service --target local --report latest

# Lister les modèles IA disponibles (Ollama ou API) et tester la connexion
sentinux providers --provider gemini --test gemini

# Changer ou consulter la langue par défaut (en, fr, es, de) et gérer le coffre de clés API
sentinux lang fr
sentinux key-status
```

---

## 🧪 Développement & Tests

```bash
uv sync --extra dev
uv run ruff check src tests
uv run pytest -v
```

## 📜 Sécurité, Historique & Licence

- Consultez [SECURITY.md](SECURITY.md) pour les détails du bouclier anti-fuite IA, du coffre chiffré et des garde-fous système.
- Consultez [CHANGELOG.md](CHANGELOG.md) pour les notes de version et [CONTRIBUTING.md](CONTRIBUTING.md) pour contribuer.
- Distribué sous licence **MIT** ([LICENSE](LICENSE)).
