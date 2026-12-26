# Politique de Sécurité — Sentinux

## Principes de conception défensive

1. **Zéro port réseau ouvert** : Sentinux fonctionne uniquement en CLI native et en application bureau native GTK 4 — aucun serveur web local n'est ouvert sur votre machine.
2. **Strictement lecture seule (zéro modification système)** : Sentinux ne modifie **jamais** les fichiers de configuration, services ou paquets de votre PC ou serveur. Pour corriger un problème, l'IA (ou les modèles intégrés hors-ligne) génère un **script Bash (`.sh`) commenté** avec sauvegardes automatiques (`/var/backups/sentinux-*`) et mode `--dry-run`, que l'administrateur relit et exécute lui-même.
3. **Validation stricte des commandes proposées par l'IA** : toute commande générée par un LLM passe par `sentinux.safety.validate_command_list()`, qui bloque les commandes destructrices (`rm -rf /`, `mkfs`, `dd` sur disque, `curl | bash`, `shutdown`, etc.) avant même leur inclusion dans le script.
4. **Bouclier Anti-Fuite IA *Fail-Closed*** (`sentinux.ai.scrubber` + `sentinux.ai.provider`) :
   - Masquage multi-couches : clés privées PEM, hachages `/etc/shadow`, clés SSH, URLs avec identifiants, clés API (OpenAI, Anthropic, AWS, GitHub, GitLab, Google, Stripe, Slack, HuggingFace ainsi que toutes les clés enregistrées dans le coffre), JWT, cookies/en-têtes HTTP, variables `password/secret/token`, e-mails, chemins `/home/<user>`, IPv4/IPv6, MAC, IBAN, cartes bancaires Luhn et secrets inconnus à haute entropie (Shannon).
   - **Mode Cloud Strict par défaut** : les blocs de preuves brutes (`evidence`) et les requêtes DNS locales ne sont pas transmis aux IA en ligne.
   - **Vérification indépendante *fail-closed*** directement dans `AIClient.chat()` : si un motif de secret résiduel est détecté, l'envoi réseau vers l'IA cloud est **bloqué** (`AIPrivacyBlockError`).
   - **Transparence totale** : `sentinux privacy-check latest` et l'onglet *Confidentialité IA* de l'application bureau affichent exactement le texte anonymisé autorisé pour l'IA.
5. **Stockage chiffré des clés API IA** (`sentinux.secrets_vault`) :
   - Sur bureau Linux, les clés API sont stockées dans le **trousseau chiffré natif du système** (`libsecret` : GNOME Keyring / KWallet).
   - En l'absence de trousseau de session (ex. serveur headless), Sentinux bascule sur un **coffre local chiffré AES-256-GCM** (`~/.sentinux/vault.enc`, permissions `0600`, dossier `0700`, dérivation PBKDF2-HMAC-SHA256 à 600 000 itérations liée à l'identifiant machine et à l'UID utilisateur).
   - **Non-divulgation** : aucune commande CLI ni aucun bouton GUI ne réaffiche ou n'exporte une clé enregistrée ; le champ de saisie est vidé immédiatement après enregistrement ; les clés stockées sont automatiquement filtrées de tous les messages d'erreur, logs et prompts IA.
   - *Transparence OS* : sur Linux, tout processus tournant sous votre propre compte utilisateur connecté (ou `root`) dispose des droits de votre session ; verrouillez votre session lorsque vous quittez votre poste.
6. **Journal transparent des commandes (`RecordingExecutor` / `sentinux log`)** : chaque commande en lecture seule, lecture de fichier ou requête OSV.dev exécutée pendant un audit (mode Standard ou Approfondi `--deep`) est consignée localement avec sa durée et son statut, **sans jamais enregistrer de mots de passe, de clés API ni de sorties brutes `stdout`**, et sans jamais transmettre ce journal aux IA.
7. **Zéro télémétrie & mode 100 % hors-ligne** : Sentinux n'envoie aucune télémétrie ni donnée personnelle. En lançant `sentinux audit --ai-provider none --no-cve` (ou avec une IA locale Ollama), **aucune requête Internet n'est émise**.
8. **Sauvegardes intégrées dans les scripts générés** : chaque script `.sh` généré inclut la fonction `backup_file()` qui copie les fichiers ciblés dans `/var/backups/sentinux-<horodatage>/` avant modification, ainsi qu'un mode simulation `--dry-run`.

## Signaler une vulnérabilité

Merci d'utiliser l'onglet **[Security Advisories](https://github.com/airoine/sentinux/security/advisories)** sur GitHub pour tout signalement privé (contournement du scrubber IA, fuite de secret, injection de commande, etc.).
