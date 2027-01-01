"""Workstation & Developer Security Hygiene + Persistence Collector (100% local, zero secret values stored).

Checks:
- SSH private keys without passphrase, bad permissions, or weak algorithms
- Exposed developer/cloud credential files (.aws/credentials, .kube/config, .netrc, .env, .git-credentials)
- Secrets leaked into shell history (counts & categories ONLY — never records secret text)
- Suspicious persistence hooks (cron, systemd user units, autostart desktop files, /etc/ld.so.preload)
- Running processes backed by deleted binaries (/proc/*/exe -> (deleted))
- Unusual/dangerous SUID binaries (GTFOBins or non-standard paths)
"""

from __future__ import annotations

import re
import shlex

from sentinux.executors.base import CommandExecutor
from sentinux.models import Finding, OSInfo, RemediationAction, RiskLevel, Severity

# Patterns used purely to COUNT leaked secret categories in shell history (never stored/displayed!)
HISTORY_SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("api_key", re.compile(r"\b(?:sk-[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{35}|gh[pousr]_[A-Za-z0-9]{20,}|glpat-[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16})\b")),
    ("auth_header", re.compile(r"Authorization\s*:\s*(?:Bearer|Basic|Token)\s+\S{10,}", re.IGNORECASE)),
    ("env_secret", re.compile(r"\b(?:export\s+)?[A-Z0-9_]*(?:API_KEY|SECRET_KEY|PASSWORD|ACCESS_TOKEN|PRIVATE_KEY)\s*=\s*['\"]?[^\s'\"]{8,}")),
    ("cli_password", re.compile(r"\b(?:mysql|psql|sshpass|curl)\b[^\n]*(?:\s-p\S{4,}|\s-u\s+\S+:\S{4,}|\sPGPASSWORD=\S{4,})")),
]

PERSISTENCE_SUSPICIOUS_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("curl_pipe_shell", re.compile(r"(?:curl|wget)[^\n|]*\|\s*(?:ba)?sh\b", re.IGNORECASE)),
    ("tmp_execution", re.compile(r"(?:/tmp/|/dev/shm/|/var/tmp/)\S+")),
    ("reverse_shell", re.compile(r"(?:/dev/tcp/|\bnc\s+.*-e\b|\bncat\b.*-e\b|python3?\s+-c\s+.*socket)", re.IGNORECASE)),
    ("encoded_payload", re.compile(r"base64\s+(?:-d|--decode)\s*\|\s*(?:ba)?sh", re.IGNORECASE)),
]

DANGEROUS_GTFOBIN_SUID = {
    "bash",
    "sh",
    "dash",
    "zsh",
    "python",
    "python3",
    "perl",
    "ruby",
    "php",
    "node",
    "find",
    "vim",
    "vi",
    "nano",
    "less",
    "more",
    "awk",
    "gawk",
    "tar",
    "cp",
    "mv",
    "dd",
    "curl",
    "wget",
    "nc",
    "ncat",
    "nmap",
    "env",
    "strace",
    "gdb",
    "ld.so",
    "docker",
}

SENSITIVE_CRED_FILES = (
    ".aws/credentials",
    ".kube/config",
    ".netrc",
    ".npmrc",
    ".pypirc",
    ".pgpass",
    ".docker/config.json",
    ".git-credentials",
    ".config/gh/hosts.yml",
)


def scan_shell_history_text(history_text: str) -> dict[str, int]:
    """Count potential leaked secret categories in shell history without storing ANY secret values."""
    counts: dict[str, int] = {}
    for line in history_text.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        for cat, pat in HISTORY_SECRET_PATTERNS:
            if pat.search(s):
                counts[cat] = counts.get(cat, 0) + 1
                break
    return counts


def scan_persistence_lines(source_label: str, content: str) -> list[str]:
    """Flag suspicious persistence lines (ignoring Sentinux's own scheduled timer)."""
    hits: list[str] = []
    for line in content.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if "sentinux" in s.lower():
            continue
        for label, pat in PERSISTENCE_SUSPICIOUS_PATTERNS:
            if pat.search(s):
                # Truncate cleanly to avoid capturing long secrets
                hits.append(f"{source_label} [{label}]: {s[:90]}")
                break
    return hits


def _resolve_audit_homes(executor: CommandExecutor) -> tuple[list[tuple[str, str]], str | None]:
    """Resolve user home directories to audit (handling `sudo`, where `$HOME` becomes `/root`).

    Returns `(homes, sudo_user)` where each entry in `homes` is `(home_expr, display_prefix)`.
    When running under `sudo`, both the invoking user's home (`/home/<user>`) and `/root` are
    inspected so workstation SSH keys, `.env` files, shell histories, and autostart/user units
    are never silently skipped. Falls back to `("$HOME", "~")` when mocked or empty.
    """
    res = executor.run(
        'if [ -n "$SUDO_USER" ] && [ "$SUDO_USER" != "root" ]; then '
        'u_home=$(getent passwd "$SUDO_USER" 2>/dev/null | cut -d: -f6); '
        '[ -n "$u_home" ] && printf "sudo_user:%s\\nsudo_home:%s\\n" "$SUDO_USER" "$u_home"; '
        'fi; '
        '[ -n "$HOME" ] && printf "home:%s\\n" "$HOME"; true',
        timeout=5,
    )
    sudo_user: str | None = None
    sudo_home: str | None = None
    current_home: str | None = None

    for raw in res.stdout.splitlines():
        line = raw.strip()
        if line.startswith("sudo_user:"):
            val = line.split(":", 1)[1].strip()
            if val and val != "root":
                sudo_user = val
        elif line.startswith("sudo_home:"):
            val = line.split(":", 1)[1].strip().rstrip("/")
            if val.startswith("/"):
                sudo_home = val
        elif line.startswith("home:"):
            val = line.split(":", 1)[1].strip().rstrip("/")
            if val.startswith("/"):
                current_home = val

    homes: list[tuple[str, str]] = []
    seen: set[str] = set()
    for candidate in (sudo_home, current_home):
        if candidate and candidate not in seen:
            seen.add(candidate)
            homes.append((candidate, candidate))

    if not homes:
        homes.append(("$HOME", "~"))

    return homes, sudo_user


def _shell_home_path(home: str, rel: str = "") -> str:
    """Format a home-relative path safely for shell execution while keeping `$HOME` expandable."""
    joined = f"{home}/{rel}" if rel else home
    if home == "$HOME":
        return f'"{joined}"'
    return shlex.quote(joined)


def _check_ssh_private_keys(
    executor: CommandExecutor,
    homes: list[tuple[str, str]],
) -> list[Finding]:
    findings: list[Finding] = []
    no_passphrase_keys: list[str] = []
    bad_perm_keys: list[str] = []
    weak_algo_keys: list[str] = []
    seen_paths: set[str] = set()

    has_keygen: bool | None = None
    for home, _prefix in homes:
        ssh_dir = _shell_home_path(home, ".ssh")
        res = executor.run(
            f"find {ssh_dir} -maxdepth 1 -type f ! -name '*.pub' ! -name 'known_hosts*' "
            "! -name 'authorized_keys*' ! -name 'config' -printf '%m %p\\n' 2>/dev/null || true",
            timeout=10,
        )
        if not res.ok or not res.stdout.strip():
            continue

        for line in res.stdout.splitlines():
            parts = line.strip().split(" ", 1)
            if len(parts) != 2:
                continue
            perm, path = parts[0], parts[1].strip()
            if path in seen_paths:
                continue
            seen_paths.add(path)

            header_res = executor.run(f"head -n 3 {shlex.quote(path)} 2>/dev/null || true", timeout=5)
            if "PRIVATE KEY" not in header_res.stdout:
                continue

            if perm not in ("600", "400"):
                bad_perm_keys.append(f"{path} (mode {perm})")

            if has_keygen is None:
                has_keygen = executor.command_exists("ssh-keygen")
            if has_keygen:
                chk = executor.run(
                    f"if ssh-keygen -y -P '' -f {shlex.quote(path)} >/dev/null 2>&1; "
                    "then echo unencrypted; else echo encrypted; fi",
                    timeout=5,
                )
                out_chk = chk.stdout.strip().lower()
                if chk.ok and out_chk != "encrypted" and (out_chk == "unencrypted" or out_chk.startswith("ssh-")):
                    no_passphrase_keys.append(path)

                fp = executor.run(f"ssh-keygen -l -f {shlex.quote(path)} 2>/dev/null || true", timeout=5)
                if fp.ok and fp.stdout.strip():
                    low_fp = fp.stdout.lower()
                    bits_m = re.match(r"^(\d+)\s+", fp.stdout.strip())
                    bits = int(bits_m.group(1)) if bits_m else 4096
                    if "(dsa)" in low_fp or ("(rsa)" in low_fp and bits < 2048):
                        weak_algo_keys.append(f"{path} ({bits} bits)")

    if no_passphrase_keys:
        findings.append(
            Finding(
                id="hygiene-ssh-key-no-passphrase",
                category="hygiene",
                severity=Severity.HIGH,
                title=f"Clé(s) privée(s) SSH sans phrase secrète ({len(no_passphrase_keys)})",
                summary=f"{len(no_passphrase_keys)} clé(s) privée(s) SSH non chiffrée(s) détectée(s) dans ~/.ssh.",
                evidence="\n".join(no_passphrase_keys),
                explanation=(
                    "Une clé privée SSH sans passphrase peut être copiée et utilisée immédiatement par tout "
                    "processus malveillant ou en cas de vol du disque non chiffré."
                ),
                recommendation=(
                    "Protégez chaque clé avec `ssh-keygen -p -f <chemin_cle>` puis utilisez `ssh-agent` "
                    "pour ne la saisir qu'une fois par session."
                ),
            )
        )

    if bad_perm_keys:
        cmds = [f"chmod 600 {shlex.quote(p.split(' (mode ', 1)[0])}" for p in bad_perm_keys]
        ssh_dirs = sorted(
            {
                p.split(" (mode ", 1)[0].rsplit("/", 1)[0]
                for p in bad_perm_keys
                if "/" in p.split(" (mode ", 1)[0]
            }
        )
        dir_cmds = [f"chmod 700 {shlex.quote(d)}" for d in ssh_dirs] or ['chmod 700 "$HOME/.ssh"']
        findings.append(
            Finding(
                id="hygiene-ssh-key-perms",
                category="hygiene",
                severity=Severity.HIGH,
                title=f"Permissions trop larges sur clé(s) privée(s) SSH ({len(bad_perm_keys)})",
                summary=", ".join(bad_perm_keys[:4]),
                evidence="\n".join(bad_perm_keys),
                explanation="Les clés privées SSH doivent être strictement lisibles uniquement par leur propriétaire (`chmod 600`).",
                recommendation="Appliquez `chmod 600` sur chaque clé privée et `chmod 700 ~/.ssh`.",
                remediation=RemediationAction(
                    id="fix-ssh-key-perms",
                    title="Restreindre les permissions des clés privées SSH à 600",
                    description="Applique chmod 700 sur les dossiers .ssh et chmod 600 sur les clés privées.",
                    commands=[*dir_cmds, *cmds],
                    risk_level=RiskLevel.LOW,
                    requires_root=False,
                    crash_warning="Sans risque ; OpenSSH exige d'ailleurs des permissions 600.",
                ),
            )
        )

    if weak_algo_keys:
        findings.append(
            Finding(
                id="hygiene-ssh-weak-algo",
                category="hygiene",
                severity=Severity.MEDIUM,
                title=f"Clé(s) SSH à algorithme obsolète ({len(weak_algo_keys)})",
                summary=", ".join(weak_algo_keys),
                evidence="\n".join(weak_algo_keys),
                explanation="Les clés DSA ou RSA < 2048 bits sont cryptographiquement obsolètes.",
                recommendation="Générez une clé moderne avec `ssh-keygen -t ed25519` et remplacez les anciennes clés.",
            )
        )

    return findings


_NON_SECRET_ENV_SUFFIXES = (
    ".example",
    ".sample",
    ".template",
    ".dist",
    ".defaults",
    ".schema",
    ".spec",
    ".test",
)

_PUBLIC_PEM_BASENAMES = {
    "ca-bundle.pem",
    "cacert.pem",
    "cacerts.pem",
    "ca-certificates.pem",
    "rootca.pem",
    "root-ca.pem",
    "fullchain.pem",
    "chain.pem",
    "cert.pem",
    "certs.pem",
    "public.pem",
    "pubkey.pem",
    "capubkey.pem",
}


def _is_non_secret_env_or_public_pem(path: str, executor: CommandExecutor) -> bool:
    """Return True if a matched `.env.*` / `*.pem` path is a public template or CA/cert bundle."""
    base = path.rsplit("/", 1)[-1].lower()
    if base.startswith(".env.") and base.endswith(_NON_SECRET_ENV_SUFFIXES):
        return True
    if base.endswith(".pem"):
        if (
            base in _PUBLIC_PEM_BASENAMES
            or "ca-bundle" in base
            or "cacert" in base
            or base.endswith(("-pub.pem", "_pub.pem", ".pub.pem", "-public.pem", "-cert.pem"))
        ):
            return True
        # Ambiguous .pem filename: only treat as secret if it actually contains a PRIVATE KEY
        chk = executor.run(
            f"grep -q 'PRIVATE KEY' {shlex.quote(path)} 2>/dev/null && echo yes || echo no",
            timeout=5,
        )
        if chk.stdout.strip() == "no":
            return True
    return False


def _check_exposed_credential_files(
    executor: CommandExecutor,
    homes: list[tuple[str, str]],
    *,
    deep_scan: bool = False,
) -> list[Finding]:
    findings: list[Finding] = []
    bad_perm_files: list[str] = []
    plaintext_cred_files: list[str] = []
    seen_bad: set[str] = set()
    seen_plain: set[str] = set()

    for home, _prefix in homes:
        rel_list = " ".join(_shell_home_path(home, p) for p in SENSITIVE_CRED_FILES)
        res = executor.run(
            f"for f in {rel_list}; do [ -f \"$f\" ] && stat -c '%a %n' \"$f\" 2>/dev/null; done; true",
            timeout=10,
        )
        for line in res.stdout.splitlines():
            parts = line.strip().split(" ", 1)
            if len(parts) != 2:
                continue
            perm, path = parts[0], parts[1].strip()
            if len(perm) >= 3 and (perm[-1] != "0" or perm[-2] != "0"):
                entry = f"{path} (mode {perm})"
                if entry not in seen_bad:
                    seen_bad.add(entry)
                    bad_perm_files.append(entry)
            if path.endswith((".git-credentials", ".netrc")) and path not in seen_plain:
                seen_plain.add(path)
                plaintext_cred_files.append(path)

        # Check for world/group-readable .env (and in deep_scan also *.pem/*.key up to depth 5, excluding caches)
        home_arg = _shell_home_path(home)
        if deep_scan:
            env_cmd = (
                f"find {home_arg} -maxdepth 5 "
                "\\( -name '.cache' -o -name 'node_modules' -o -name '.venv' -o -name '.git' -o -name 'Trash' \\) -prune -o "
                "-type f \\( -name '.env' -o -name '.env.*' -o -name '*.pem' -o -name '*.key' \\) "
                "-perm /077 -printf '%m %p\\n' 2>/dev/null | head -n 40 || true"
            )
            env_timeout = 25
        else:
            env_cmd = (
                f"find {home_arg} -maxdepth 3 -type f -name '.env' -perm /077 "
                "-printf '%m %p\\n' 2>/dev/null | head -n 15 || true"
            )
            env_timeout = 10

        env_res = executor.run(env_cmd, timeout=env_timeout)
        for line in env_res.stdout.splitlines():
            parts = line.strip().split(" ", 1)
            if len(parts) == 2:
                fpath = parts[1].strip()
                if _is_non_secret_env_or_public_pem(fpath, executor):
                    continue
                entry = f"{fpath} (mode {parts[0]})"
                if entry not in seen_bad:
                    seen_bad.add(entry)
                    bad_perm_files.append(entry)

    if bad_perm_files:
        cmds = [f"chmod 600 {shlex.quote(p.split(' (mode ', 1)[0])}" for p in bad_perm_files[:20]]
        findings.append(
            Finding(
                id="hygiene-secret-file-perms",
                category="hygiene",
                severity=Severity.HIGH,
                title=f"Fichier(s) d'identifiants ou `.env` lisibles par d'autres utilisateurs ({len(bad_perm_files)})",
                summary=f"{len(bad_perm_files)} fichier(s) sensible(s) avec permissions trop larges.",
                evidence="\n".join(bad_perm_files[:15]),
                explanation=(
                    "Des fichiers contenant des clés cloud, tokens ou mots de passe (`.aws/credentials`, `.kube/config`, "
                    "`.env`, etc.) sont lisibles par le groupe ou tous les utilisateurs locaux."
                ),
                recommendation="Restreignez ces fichiers en lecture/écriture propriétaire uniquement (`chmod 600`).",
                remediation=RemediationAction(
                    id="fix-secret-file-perms",
                    title="Restreindre les permissions des fichiers d'identifiants et .env à 600",
                    description="Applique `chmod 600` sur les fichiers sensibles détectés.",
                    commands=cmds,
                    risk_level=RiskLevel.LOW,
                    requires_root=False,
                    crash_warning="Sans risque pour les fichiers personnels ; vérifiez qu'aucun autre compte de service ne doit lire un `.env`.",
                ),
            )
        )

    if plaintext_cred_files:
        findings.append(
            Finding(
                id="hygiene-plaintext-creds",
                category="hygiene",
                severity=Severity.MEDIUM,
                title=f"Identifiants en clair sur disque ({len(plaintext_cred_files)} fichier(s))",
                summary=f"Fichier(s) détecté(s) : {', '.join(plaintext_cred_files)}.",
                evidence="\n".join(plaintext_cred_files),
                explanation=(
                    "Les fichiers `.git-credentials` et `.netrc` stockent des mots de passe ou tokens en texte clair "
                    "au lieu d'utiliser le trousseau chiffré du système (libsecret)."
                ),
                recommendation=(
                    "Migrez Git vers le helper libsecret (`git config --global credential.helper libsecret`) "
                    "ou des clés SSH, puis supprimez `~/.git-credentials`."
                ),
            )
        )

    return findings


def _check_shell_history_leaks(
    executor: CommandExecutor,
    homes: list[tuple[str, str]],
    *,
    deep_scan: bool = False,
) -> list[Finding]:
    """Scan user shell history files locally — report ONLY counts and categories, NEVER secret values."""
    total_counts: dict[str, int] = {}
    affected_files: list[str] = []
    tail_lines = 5000 if deep_scan else 2000

    for home, display_prefix in homes:
        for rel in (".bash_history", ".zsh_history", ".local/share/fish/fish_history"):
            hist_path = _shell_home_path(home, rel)
            res = executor.run(
                f"[ -f {hist_path} ] && tail -n {tail_lines} {hist_path} 2>/dev/null || true",
                timeout=10,
            )
            if not res.ok or not res.stdout:
                continue
            counts = scan_shell_history_text(res.stdout)
            if counts:
                label = f"{display_prefix}/{rel}"
                if label not in affected_files:
                    affected_files.append(label)
                for k, v in counts.items():
                    total_counts[k] = total_counts.get(k, 0) + v

    if not total_counts:
        return []

    total = sum(total_counts.values())
    cats_str = ", ".join(f"{k}: {v}" for k, v in sorted(total_counts.items()))
    return [
        Finding(
            id="hygiene-shell-history-secrets",
            category="hygiene",
            severity=Severity.HIGH,
            title=f"Secret(s) potentiel(s) détecté(s) dans l'historique shell ({total} ligne(s))",
            summary=f"Fichiers : {', '.join(affected_files)} — Catégories : {cats_str} (aucune valeur enregistrée).",
            evidence=f"Fichiers: {', '.join(affected_files)} | Comptage: {cats_str}",
            explanation=(
                "Des clés API, en-têtes Authorization ou mots de passe ont été saisis directement en ligne "
                "de commande et enregistrés en clair dans l'historique de votre shell."
            ),
            recommendation=(
                "Nettoyez les lignes sensibles de votre historique (`history -d` / édition du fichier), "
                "faites tourner les clés exposées et préfixez les commandes sensibles par un espace (`HISTCONTROL=ignorespace`)."
            ),
        )
    ]


def _check_persistence_and_runtime(
    executor: CommandExecutor,
    homes: list[tuple[str, str]],
    *,
    sudo_user: str | None = None,
    deep_scan: bool = False,
) -> list[Finding]:
    findings: list[Finding] = []

    # 1. /etc/ld.so.preload hook (classic Linux rootkit/injection vector)
    preload = (executor.read_file("/etc/ld.so.preload") or "").strip()
    preload_lines = [ln.strip() for ln in preload.splitlines() if ln.strip() and not ln.strip().startswith("#")]
    if preload_lines:
        findings.append(
            Finding(
                id="hygiene-ld-preload",
                category="persistence",
                severity=Severity.CRITICAL,
                title="Bibliothèque injectée via `/etc/ld.so.preload` détectée",
                summary=f"Entrée(s) : {', '.join(preload_lines[:5])}.",
                evidence="\n".join(preload_lines),
                explanation=(
                    "`/etc/ld.so.preload` force le chargement d'une bibliothèque partagée dans TOUS les processus "
                    "du système. Sauf outil d'entreprise explicitement connu, c'est un vecteur classique de rootkit."
                ),
                recommendation="Vérifiez immédiatement l'origine et le paquet propriétaire (`dpkg -S` / `rpm -qf`) de chaque bibliothèque listée.",
            )
        )

    # 2. Suspicious cron / autostart / user systemd persistence entries
    suspicious_hits: list[str] = []
    if sudo_user:
        user_cron = executor.run(f"crontab -u {shlex.quote(sudo_user)} -l 2>/dev/null || true", timeout=6)
        if user_cron.stdout.strip():
            suspicious_hits.extend(scan_persistence_lines(f"crontab({sudo_user})", user_cron.stdout))

    cron_res = executor.run("crontab -l 2>/dev/null || true", timeout=6)
    if cron_res.stdout.strip():
        suspicious_hits.extend(scan_persistence_lines("crontab", cron_res.stdout))

    etc_cron = executor.run("head -n 60 /etc/cron.d/* 2>/dev/null || true", timeout=6)
    if etc_cron.stdout.strip():
        suspicious_hits.extend(scan_persistence_lines("/etc/cron.d", etc_cron.stdout))

    for home, display_prefix in homes:
        autostart_dir = _shell_home_path(home, ".config/autostart")
        autostart = executor.run(
            f"grep -H '^Exec=' {autostart_dir}/*.desktop 2>/dev/null || true",
            timeout=6,
        )
        if autostart.stdout.strip():
            suspicious_hits.extend(scan_persistence_lines(f"autostart({display_prefix})", autostart.stdout))

        user_units_dir = _shell_home_path(home, ".config/systemd/user")
        user_units = executor.run(
            f"grep -H '^ExecStart=' {user_units_dir}/*.service 2>/dev/null || true",
            timeout=6,
        )
        if user_units.stdout.strip():
            suspicious_hits.extend(scan_persistence_lines(f"systemd-user({display_prefix})", user_units.stdout))

    if deep_scan:
        sys_cron = executor.run(
            "cat /etc/crontab /etc/cron.hourly/* /etc/cron.daily/* 2>/dev/null | head -n 300 || true",
            timeout=10,
        )
        if sys_cron.stdout.strip():
            suspicious_hits.extend(scan_persistence_lines("/etc/cron*", sys_cron.stdout))
        sys_units = executor.run(
            "grep -H '^ExecStart=' /etc/systemd/system/*.service 2>/dev/null | head -n 200 || true",
            timeout=10,
        )
        if sys_units.stdout.strip():
            suspicious_hits.extend(scan_persistence_lines("/etc/systemd/system", sys_units.stdout))

    if suspicious_hits:
        findings.append(
            Finding(
                id="hygiene-persistence-suspicious",
                category="persistence",
                severity=Severity.HIGH,
                title=f"Entrée(s) de persistance suspecte(s) détectée(s) ({len(suspicious_hits)})",
                summary=suspicious_hits[0],
                evidence="\n".join(suspicious_hits[:15]),
                explanation=(
                    "Des commandes exécutées automatiquement au démarrage ou par cron contiennent des motifs "
                    "risqués (téléchargement pipé vers shell, exécution depuis /tmp ou /dev/shm, base64)."
                ),
                recommendation="Auditez manuellement chaque tâche listée et supprimez toute entrée inconnue.",
            )
        )

    # 3. Processes running from deleted binaries in /tmp or /dev/shm or unexpected paths
    del_res = executor.run(
        "for p in /proc/[0-9]*/exe; do "
        "t=$(readlink \"$p\" 2>/dev/null) || continue; "
        "case \"$t\" in *'(deleted)'*) echo \"${p#/proc/} -> $t\" ;; esac; "
        "done 2>/dev/null | head -n 20",
        timeout=10,
    )
    suspicious_deleted: list[str] = []
    for line in del_res.stdout.splitlines():
        if any(p in line for p in ("/tmp/", "/dev/shm/", "/var/tmp/", "/home/")):
            suspicious_deleted.append(line.strip())
    if suspicious_deleted:
        findings.append(
            Finding(
                id="hygiene-deleted-running-binary",
                category="persistence",
                severity=Severity.HIGH,
                title=f"Processus en cours sur binaire supprimé en zone utilisateur/temp ({len(suspicious_deleted)})",
                summary=suspicious_deleted[0],
                evidence="\n".join(suspicious_deleted),
                explanation=(
                    "Un processus dont l'exécutable dans `/tmp`, `/dev/shm` ou `/home` a été supprimé du disque "
                    "est un comportement fréquemment utilisé par les malwares pour dissimuler leur binaire."
                ),
                recommendation="Inspectez le PID (`ps -fp <PID>`, `ss -tulpn`), vérifiez sa légitimité et tuez-le si inconnu.",
            )
        )

    # 4. Dangerous SUID/SGID binaries (GTFOBins or non-standard paths)
    if deep_scan:
        suid_cmd = (
            "find /usr /opt /var /tmp /var/tmp /dev/shm /home -xdev -type f -perm /6000 2>/dev/null | head -n 200"
        )
        suid_timeout = 35
    else:
        suid_cmd = (
            "find /usr/bin /usr/sbin /usr/local/bin /tmp /var/tmp -maxdepth 3 -xdev -type f -perm -4000 2>/dev/null | head -n 100"
        )
        suid_timeout = 12
    suid_res = executor.run(suid_cmd, timeout=suid_timeout)
    risky_suid: list[str] = []
    for path in suid_res.stdout.splitlines():
        p = path.strip()
        if not p:
            continue
        base = p.rsplit("/", 1)[-1]
        if base in DANGEROUS_GTFOBIN_SUID or p.startswith(("/tmp/", "/var/tmp/", "/dev/shm/", "/home/", "/usr/local/")):
            risky_suid.append(p)
    if risky_suid:
        cmds = [f"chmod u-s {shlex.quote(p)}" for p in risky_suid[:10]]
        findings.append(
            Finding(
                id="hygiene-dangerous-suid",
                category="persistence",
                severity=Severity.CRITICAL,
                title=f"Binaire(s) SUID à risque d'élévation de privilèges ({len(risky_suid)})",
                summary=f"SUID anormal : {', '.join(risky_suid[:6])}.",
                evidence="\n".join(risky_suid),
                explanation=(
                    "Un bit SUID root sur un interpréteur ou utilitaire système (python, bash, find, vim, etc.) "
                    "ou dans `/tmp` permet à n'importe quel utilisateur local de devenir root trivialement."
                ),
                recommendation="Retirez immédiatement le bit SUID (`chmod u-s <binaire>`) sur tout binaire non légitime.",
                remediation=RemediationAction(
                    id="fix-dangerous-suid",
                    title="Retirer le bit SUID des binaires à risque détectés",
                    description="Supprime le bit SUID (`chmod u-s`) sur les binaires anormaux.",
                    commands=cmds,
                    risk_level=RiskLevel.MEDIUM,
                    requires_root=True,
                    crash_warning="Vérifiez qu'aucun outil interne légitime n'a volontairement besoin du bit SUID avant d'exécuter.",
                ),
            )
        )

    return findings


def collect_hygiene_and_persistence_findings(
    executor: CommandExecutor,
    os_info: OSInfo,
    *,
    deep_scan: bool = False,
) -> list[Finding]:
    """Run all workstation/developer security hygiene and persistence checks (read-only, zero secrets stored)."""
    _ = os_info
    homes, sudo_user = _resolve_audit_homes(executor)
    findings: list[Finding] = []
    findings.extend(_check_ssh_private_keys(executor, homes))
    findings.extend(_check_exposed_credential_files(executor, homes, deep_scan=deep_scan))
    findings.extend(_check_shell_history_leaks(executor, homes, deep_scan=deep_scan))
    findings.extend(
        _check_persistence_and_runtime(executor, homes, sudo_user=sudo_user, deep_scan=deep_scan)
    )
    return findings
