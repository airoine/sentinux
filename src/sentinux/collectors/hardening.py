"""Linux system hardening collectors for Ubuntu, Debian, and Fedora."""

from __future__ import annotations

import re
import shlex

from sentinux.executors.base import CommandExecutor
from sentinux.models import (
    DistroFamily,
    Finding,
    OSInfo,
    RemediationAction,
    RiskLevel,
    Severity,
)

EXPECTED_SYSCTL: list[tuple[str, str, str, Severity]] = [
    (
        "kernel.randomize_va_space",
        "2",
        "Active l'ASLR complet pour rendre les exploits mémoire beaucoup plus difficiles.",
        Severity.HIGH,
    ),
    (
        "kernel.kptr_restrict",
        "1",
        "Masque les adresses mémoire du noyau aux utilisateurs non privilégiés.",
        Severity.MEDIUM,
    ),
    (
        "kernel.dmesg_restrict",
        "1",
        "Restreint l'accès aux logs du noyau (dmesg) à root.",
        Severity.LOW,
    ),
    (
        "net.ipv4.tcp_syncookies",
        "1",
        "Protège contre les attaques par saturation SYN flood.",
        Severity.MEDIUM,
    ),
    (
        "net.ipv4.conf.all.rp_filter",
        "1",
        "Active le filtrage de chemin inverse contre l'usurpation d'adresse IP (IP spoofing).",
        Severity.MEDIUM,
    ),
    (
        "net.ipv4.conf.all.accept_redirects",
        "0",
        "Refuse les redirections ICMP qui peuvent permettre des attaques MITM.",
        Severity.MEDIUM,
    ),
    (
        "kernel.yama.ptrace_scope",
        "1",
        "Empêche un processus non privilégié d'inspecter la mémoire d'un autre processus.",
        Severity.MEDIUM,
    ),
]

LEGACY_RISKY_SERVICES: dict[str, tuple[Severity, str]] = {
    "telnet.socket": (Severity.CRITICAL, "Protocole Telnet non chiffré (mots de passe en clair)."),
    "telnetd.service": (Severity.CRITICAL, "Service Telnet non chiffré actif."),
    "rsh.socket": (Severity.CRITICAL, "Service rsh obsolète et non chiffré."),
    "vsftpd.service": (Severity.HIGH, "Serveur FTP potentiellement non chiffré actif — privilégier SFTP."),
    "proftpd.service": (Severity.HIGH, "Serveur FTP actif — vérifier TLS ou migrer vers SFTP."),
    "cups-browsed.service": (Severity.MEDIUM, "Découverte automatique d'imprimantes réseau (historiquement exposée à des failles RCE)."),
    "avahi-daemon.service": (Severity.LOW, "Service mDNS/Zeroconf actif (utile sur PC local, souvent inutile sur un serveur)."),
    "rpcbind.service": (Severity.MEDIUM, "Service RPCbind actif (surface d'attaque NFS si non nécessaire)."),
}


def parse_sshd_effective_config(raw_config: str) -> dict[str, str]:
    """Parse sshd_config directives (first occurrence wins in OpenSSH)."""
    settings: dict[str, str] = {}
    for line in raw_config.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        parts = stripped.split(None, 1)
        if len(parts) == 2:
            key = parts[0].lower()
            val = parts[1].strip()
            if key not in settings:
                settings[key] = val
    return settings


def check_ssh_hardening(executor: CommandExecutor, os_info: OSInfo) -> list[Finding]:
    """Audit OpenSSH server configuration if installed."""
    findings: list[Finding] = []
    sshd_exists = executor.file_exists("/etc/ssh/sshd_config")
    if not sshd_exists:
        return findings

    # Check if sshd is actually active/running
    svc_res = executor.run(
        "systemctl is-active ssh 2>/dev/null || systemctl is-active sshd 2>/dev/null || echo inactive"
    )
    ssh_active = "active" in svc_res.stdout.splitlines()

    # Try sshd -T first (effective merged config), fallback to reading sshd_config + drop-ins
    eff_res = executor.run("sshd -T 2>/dev/null")
    if eff_res.ok and eff_res.stdout.strip():
        cfg = parse_sshd_effective_config(eff_res.stdout)
    else:
        combined = ""
        dropins = executor.run("cat /etc/ssh/sshd_config.d/*.conf 2>/dev/null")
        if dropins.stdout:
            combined += dropins.stdout + "\n"
        main_cfg = executor.read_file("/etc/ssh/sshd_config") or ""
        combined += main_cfg
        cfg = parse_sshd_effective_config(combined)

    if not cfg:
        return findings

    reload_cmd = (
        "sshd -t && (systemctl reload ssh || systemctl reload sshd)"
        if os_info.family in (DistroFamily.UBUNTU, DistroFamily.DEBIAN)
        else "sshd -t && systemctl reload sshd"
    )

    permit_root = cfg.get("permitrootlogin", "prohibit-password").lower()
    if permit_root == "yes":
        findings.append(
            Finding(
                id="ssh-permit-root-login",
                category="ssh",
                severity=Severity.CRITICAL if ssh_active else Severity.HIGH,
                title="Connexion SSH directe en root autorisée (PermitRootLogin yes)",
                summary="Le serveur SSH autorise l'authentification directe sur le compte root.",
                evidence=f"PermitRootLogin = {permit_root} (service actif: {ssh_active})",
                explanation=(
                    "Permettre la connexion directe en root expose votre machine aux attaques "
                    "par force brute sur le compte le plus privilégié du système."
                ),
                recommendation="Désactiver PermitRootLogin (mettre à 'no') et utiliser un utilisateur standard avec sudo.",
                remediation=RemediationAction(
                    id="fix-ssh-root-login",
                    title="Interdire la connexion SSH directe en root",
                    description="Ajoute une règle drop-in /etc/ssh/sshd_config.d/99-sentinux-ssh.conf avec PermitRootLogin no, valide avec sshd -t puis recharge SSH.",
                    commands=[
                        "mkdir -p /etc/ssh/sshd_config.d",
                        "printf 'PermitRootLogin no\\n' | tee -a /etc/ssh/sshd_config.d/99-sentinux-ssh.conf >/dev/null",
                        reload_cmd,
                    ],
                    files_affected=["/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/99-sentinux-ssh.conf"],
                    risk_level=RiskLevel.CRITICAL,
                    requires_root=True,
                    crash_warning=(
                        "ATTENTION : Si vous vous connectez actuellement uniquement en tant que 'root' "
                        "sans autre utilisateur sudo configuré, vous perdrez l'accès SSH au serveur !"
                    ),
                    rollback_hint="Supprimer /etc/ssh/sshd_config.d/99-sentinux-ssh.conf et recharger sshd.",
                    dead_man_switch=True,
                ),
            )
        )

    permit_empty = cfg.get("permitemptypasswords", "no").lower()
    if permit_empty == "yes":
        findings.append(
            Finding(
                id="ssh-empty-passwords",
                category="ssh",
                severity=Severity.CRITICAL,
                title="Mots de passe SSH vides autorisés (PermitEmptyPasswords yes)",
                summary="OpenSSH autorise la connexion à des comptes sans mot de passe.",
                evidence=f"PermitEmptyPasswords = {permit_empty}",
                explanation="Un compte sans mot de passe peut être compromis immédiatement via SSH.",
                recommendation="Définir PermitEmptyPasswords à 'no'.",
                remediation=RemediationAction(
                    id="fix-ssh-empty-passwords",
                    title="Interdire les mots de passe vides en SSH",
                    description="Ajoute PermitEmptyPasswords no dans sshd_config.d et recharge SSH.",
                    commands=[
                        "mkdir -p /etc/ssh/sshd_config.d",
                        "printf 'PermitEmptyPasswords no\\n' | tee -a /etc/ssh/sshd_config.d/99-sentinux-ssh.conf >/dev/null",
                        reload_cmd,
                    ],
                    files_affected=["/etc/ssh/sshd_config.d/99-sentinux-ssh.conf"],
                    risk_level=RiskLevel.HIGH,
                    requires_root=True,
                    dead_man_switch=True,
                ),
            )
        )

    password_auth = cfg.get("passwordauthentication", "yes").lower()
    if password_auth == "yes" and ssh_active:
        findings.append(
            Finding(
                id="ssh-password-auth",
                category="ssh",
                severity=Severity.HIGH,
                title="Authentification SSH par mot de passe activée",
                summary="Le serveur SSH accepte les mots de passe au lieu d'imposer des clés SSH.",
                evidence=f"PasswordAuthentication = {password_auth}",
                explanation=(
                    "L'authentification par mot de passe rend le serveur vulnérable au brute-force "
                    "et au vol d'identifiants. Les clés SSH Ed25519 sont beaucoup plus sûres."
                ),
                recommendation="Configurer d'abord vos clés SSH dans ~/.ssh/authorized_keys, puis désactiver PasswordAuthentication.",
                remediation=RemediationAction(
                    id="fix-ssh-password-auth",
                    title="Désactiver l'authentification SSH par mot de passe",
                    description="Impose l'authentification par clé SSH uniquement.",
                    commands=[
                        "mkdir -p /etc/ssh/sshd_config.d",
                        "printf 'PasswordAuthentication no\\nKbdInteractiveAuthentication no\\n' | tee -a /etc/ssh/sshd_config.d/99-sentinux-ssh.conf >/dev/null",
                        reload_cmd,
                    ],
                    files_affected=["/etc/ssh/sshd_config.d/99-sentinux-ssh.conf"],
                    risk_level=RiskLevel.CRITICAL,
                    requires_root=True,
                    crash_warning=(
                        "ATTENTION CRITIQUE : N'appliquez ce correctif QUE si vous avez déjà testé "
                        "une connexion par clé SSH, sinon vous serez verrouillé hors du serveur !"
                    ),
                    rollback_hint="Restaurer la sauvegarde ou supprimer la ligne dans /etc/ssh/sshd_config.d/99-sentinux-ssh.conf.",
                    dead_man_switch=True,
                ),
            )
        )

    x11 = cfg.get("x11forwarding", "no").lower()
    if x11 == "yes" and ssh_active:
        findings.append(
            Finding(
                id="ssh-x11-forwarding",
                category="ssh",
                severity=Severity.LOW,
                title="X11Forwarding activé dans SSH",
                summary="Le transfert graphique X11 est activé sur le serveur SSH.",
                evidence=f"X11Forwarding = {x11}",
                explanation="S'il n'est pas utilisé, X11Forwarding élargit inutilement la surface d'attaque graphique.",
                recommendation="Désactiver X11Forwarding ('X11Forwarding no') sauf besoin explicite.",
                remediation=RemediationAction(
                    id="fix-ssh-x11",
                    title="Désactiver X11Forwarding dans SSH",
                    description="Désactive X11Forwarding dans sshd_config.d et recharge SSH.",
                    commands=[
                        "mkdir -p /etc/ssh/sshd_config.d",
                        "printf 'X11Forwarding no\\n' | tee -a /etc/ssh/sshd_config.d/99-sentinux-ssh.conf >/dev/null",
                        reload_cmd,
                    ],
                    files_affected=["/etc/ssh/sshd_config.d/99-sentinux-ssh.conf"],
                    risk_level=RiskLevel.MEDIUM,
                    requires_root=True,
                ),
            )
        )

    max_tries_raw = cfg.get("maxauthtries", "6")
    try:
        max_tries = int(max_tries_raw)
    except ValueError:
        max_tries = 6
    if max_tries > 4 and ssh_active:
        findings.append(
            Finding(
                id="ssh-max-auth-tries",
                category="ssh",
                severity=Severity.LOW,
                title=f"Limite de tentatives SSH élevée (MaxAuthTries={max_tries})",
                summary="OpenSSH autorise plus de 4 tentatives d'authentification par connexion.",
                evidence=f"MaxAuthTries = {max_tries}",
                explanation="Réduire MaxAuthTries à 3 ralentit les tentatives de devinette de mots de passe/clés.",
                recommendation="Définir MaxAuthTries à 3 dans /etc/ssh/sshd_config.d/99-sentinux-ssh.conf.",
                remediation=RemediationAction(
                    id="fix-ssh-max-tries",
                    title="Limiter MaxAuthTries à 3 dans SSH",
                    description="Ajoute MaxAuthTries 3 et recharge SSH.",
                    commands=[
                        "mkdir -p /etc/ssh/sshd_config.d",
                        "printf 'MaxAuthTries 3\\n' | tee -a /etc/ssh/sshd_config.d/99-sentinux-ssh.conf >/dev/null",
                        reload_cmd,
                    ],
                    files_affected=["/etc/ssh/sshd_config.d/99-sentinux-ssh.conf"],
                    risk_level=RiskLevel.MEDIUM,
                    requires_root=True,
                ),
            )
        )

    return findings


_PERM_DENIED_MARKERS = (
    "operation not permitted",
    "permission denied",
    "you must be root",
    "must be root",
    "can't initialize iptables table",
    "opération non permise",
    "permission non accordée",
    "vous devez être root",
)


def parse_iptables_rules(output: str) -> dict[str, bool]:
    """Parse `iptables -S` or `ip6tables -S` output to evaluate real inbound filtering.

    Distinguishes real host INPUT filtering (`-P INPUT DROP/REJECT` or an inbound `DROP`/`REJECT`
    or managed firewall chain jump) from Docker/libvirt-only tables where INPUT stays wide open.
    """
    low = output.lower()
    perm_denied = any(m in low for m in _PERM_DENIED_MARKERS)
    has_tables = False
    input_policy_restrictive = False
    input_has_drop_or_fw_jump = False
    has_docker_chains = False

    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith("-P "):
            has_tables = True
            parts = line.split()
            if len(parts) >= 3 and parts[1] == "INPUT" and parts[2] in ("DROP", "REJECT"):
                input_policy_restrictive = True
        elif line.startswith("-N "):
            has_tables = True
            if "DOCKER" in line.upper():
                has_docker_chains = True
        elif line.startswith("-A "):
            has_tables = True
            if "DOCKER" in line.upper():
                has_docker_chains = True
            if line.startswith("-A INPUT "):
                # Explicit inbound DROP/REJECT or jump into a managed host firewall chain
                if re.search(r"-j\s+(DROP|REJECT|ufw-|IN_|INPUT_|FIREWALL|FW_|SHOREWALL|f2b-)", line):
                    input_has_drop_or_fw_jump = True

    return {
        "has_tables": has_tables,
        "input_filtered": input_policy_restrictive or input_has_drop_or_fw_jump,
        "has_docker_chains": has_docker_chains,
        "permission_denied": perm_denied,
    }


def parse_nft_ruleset_inbound(output: str) -> dict[str, bool]:
    """Parse `nft list ruleset` output to distinguish real inbound filtering from NAT/Docker-only tables."""
    low = output.lower()
    perm_denied = any(m in low for m in _PERM_DENIED_MARKERS)
    has_any_chain = "chain " in low
    has_input_hook = "hook input" in low
    input_filtered = False

    if has_input_hook:
        # Look for `policy drop` or explicit drop/reject rules in the ruleset when an input hook exists
        if "policy drop" in low or re.search(r"\b(drop|reject)\b", low):
            input_filtered = True
    elif has_any_chain and "docker" not in low and ("policy drop" in low or re.search(r"\b(drop|reject)\b", low)):
        # Custom non-Docker nftables snippet (e.g. truncated ruleset with drop/reject rules)
        input_filtered = True

    return {
        "has_any_chain": has_any_chain,
        "has_input_hook": has_input_hook,
        "input_filtered": input_filtered,
        "permission_denied": perm_denied,
    }


def check_firewall(executor: CommandExecutor, os_info: OSInfo) -> list[Finding]:
    """Check firewall status across Ubuntu/Debian (UFW/nftables/iptables/ip6tables) and Fedora (firewalld/nftables/iptables)."""
    findings: list[Finding] = []
    fw_active = False
    ipv4_iptables_filtered = False
    docker_only_warning = False
    perm_denied = False
    evidence_parts: list[str] = []

    if os_info.firewall_tool == "ufw":
        res = executor.run("ufw status 2>/dev/null || systemctl is-active ufw 2>/dev/null")
        out = res.stdout.strip()
        evidence_parts.append(f"ufw: {out or res.stderr.strip()}")
        if "Status: active" in out or out == "active":
            fw_active = True
    elif os_info.firewall_tool == "firewalld":
        res = executor.run("firewall-cmd --state 2>/dev/null || systemctl is-active firewalld 2>/dev/null")
        out = res.stdout.strip()
        evidence_parts.append(f"firewalld: {out or res.stderr.strip()}")
        if out in ("running", "active"):
            fw_active = True

    if not fw_active:
        fw_svc = executor.run(
            "for s in nftables netfilter-persistent iptables ip6tables ferm shorewall; do "
            "systemctl is-active --quiet $s 2>/dev/null && echo $s; done || true"
        )
        active_svcs = [ln.strip() for ln in fw_svc.stdout.splitlines() if ln.strip() and ln.strip() != "inactive"]
        if not active_svcs:
            # Compatibility fallback for mocked `systemctl is-active nftables` outputs returning "active"
            nft_svc = executor.run(
                "systemctl is-active nftables 2>/dev/null || systemctl is-active netfilter-persistent 2>/dev/null || true"
            )
            nft_state = nft_svc.stdout.strip().splitlines()[0].strip() if nft_svc.stdout.strip() else ""
            if nft_state == "active":
                active_svcs = ["nftables"]
        if active_svcs:
            fw_active = True
            evidence_parts.append(f"service(s) pare-feu systemd actif(s) : {', '.join(active_svcs)}")

    if not fw_active:
        nft_res = executor.run("nft list ruleset 2>&1 | head -n 200")
        nft_out = (nft_res.stdout or "") + "\n" + (nft_res.stderr or "")
        nft_parsed = parse_nft_ruleset_inbound(nft_out)
        if nft_parsed["input_filtered"]:
            fw_active = True
            evidence_parts.append("nftables: filtrage entrant actif détecté")
        elif nft_parsed["has_any_chain"] and not nft_parsed["has_input_hook"]:
            docker_only_warning = True
            evidence_parts.append("nftables: chaînes présentes mais aucun filtrage entrant (hook input) détecté")
        elif nft_parsed["permission_denied"]:
            perm_denied = True
            evidence_parts.append("nftables: lecture du ruleset refusée sans privilèges root/sudo")

    if not fw_active:
        ipt_res = executor.run("iptables -S 2>&1 | head -n 200")
        ipt_out = (ipt_res.stdout or "") + "\n" + (ipt_res.stderr or "")
        ipt_parsed = parse_iptables_rules(ipt_out)
        if ipt_parsed["input_filtered"]:
            fw_active = True
            ipv4_iptables_filtered = True
            evidence_parts.append("iptables: filtrage entrant IPv4 actif détecté")
        elif ipt_parsed["has_tables"]:
            if ipt_parsed["has_docker_chains"]:
                docker_only_warning = True
                evidence_parts.append("iptables: chaînes Docker détectées mais politique INPUT en ACCEPT sans filtrage entrant")
            else:
                evidence_parts.append("iptables: politique INPUT en ACCEPT sans règle de blocage entrant")
        elif ipt_parsed["permission_denied"]:
            perm_denied = True
            evidence_parts.append("iptables: lecture des règles refusée sans privilèges root/sudo")

    # Bonus security check: IPv4 filtered via iptables, verify IPv6 (ip6tables) isn't left wide open
    if ipv4_iptables_filtered:
        ipv6_disabled = (executor.read_file("/proc/sys/net/ipv6/conf/all/disable_ipv6") or "").strip() == "1"
        if not ipv6_disabled:
            ip6_res = executor.run("ip6tables -S 2>&1 | head -n 200")
            ip6_out = (ip6_res.stdout or "") + "\n" + (ip6_res.stderr or "")
            ip6_parsed = parse_iptables_rules(ip6_out)
            if ip6_parsed["has_tables"] and not ip6_parsed["input_filtered"]:
                findings.append(
                    Finding(
                        id="firewall-ipv6-unfiltered",
                        category="firewall",
                        severity=Severity.MEDIUM,
                        title="Pare-feu IPv4 actif (iptables), mais trafic IPv6 non filtré (ip6tables)",
                        summary="Les connexions entrantes IPv4 sont filtrées via iptables, mais ip6tables laisse la chaîne INPUT en ACCEPT.",
                        evidence="iptables: INPUT filtré | ip6tables: -P INPUT ACCEPT sans règle DROP/REJECT",
                        explanation=(
                            "Sur un réseau dual-stack (IPv4 + IPv6), filtrer uniquement `iptables` sans configurer "
                            "`ip6tables` laisse tous les ports écoutant en IPv6 (`::`) accessibles sans filtrage."
                        ),
                        recommendation="Configurez `ip6tables` (ou migrez vers `nftables`/`ufw`/`firewalld` qui gèrent IPv4 et IPv6 ensemble).",
                        remediation=RemediationAction(
                            id="fix-ip6tables-input",
                            title="Filtrer le trafic entrant IPv6 via ip6tables (SSH et ICMPv6 autorisés)",
                            description="Applique une politique entrante restrictive IPv6 en préservant loopback, connexions établies, ICMPv6 et SSH.",
                            commands=[
                                "ip6tables -A INPUT -i lo -j ACCEPT",
                                "ip6tables -A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
                                "ip6tables -A INPUT -p ipv6-icmp -j ACCEPT",
                                "ip6tables -A INPUT -p tcp --dport 22 -j ACCEPT",
                                "ip6tables -P INPUT DROP",
                            ],
                            files_affected=["/etc/iptables/rules.v6"],
                            risk_level=RiskLevel.HIGH,
                            requires_root=True,
                            crash_warning=(
                                "ATTENTION : Vérifiez vos services IPv6 et votre port SSH avant de passer ip6tables INPUT en DROP."
                            ),
                            rollback_hint="ip6tables -P INPUT ACCEPT",
                            dead_man_switch=True,
                        ),
                    )
                )

    if not fw_active and perm_denied and os_info.firewall_tool in ("nftables", "iptables") and not os_info.is_root:
        findings.append(
            Finding(
                id="firewall-unverified-no-root",
                category="firewall",
                severity=Severity.INFO,
                title=f"Pare-feu {os_info.firewall_tool} détecté mais règles non vérifiables sans sudo",
                summary=(
                    f"L'outil {os_info.firewall_tool} est installé, mais aucun service systemd dédié n'est actif "
                    "et la lecture des règles noyau (`nft list ruleset` / `iptables -S`) nécessite les droits root/sudo."
                ),
                evidence="; ".join(evidence_parts),
                explanation=(
                    "Sous Linux, l'inspection en direct des tables noyau netfilter (`nft list ruleset` / `iptables -S`) "
                    "nécessite la capacité CAP_NET_ADMIN (root/sudo). Sans élévation, Sentinux ne peut "
                    "pas confirmer si des règles manuelles sont chargées en mémoire."
                ),
                recommendation="Relancez l'audit avec `--sudo` (ou cochez « Utiliser sudo » dans l'interface) pour vérifier le ruleset actif.",
            )
        )
        return findings

    if not fw_active:
        if os_info.firewall_tool == "nftables":
            commands = [
                "systemctl enable --now nftables",
                "nft list ruleset",
            ]
            fw_name = "nftables"
            files_aff = ["/etc/nftables.conf"]
            rollback = "systemctl stop nftables"
        elif os_info.firewall_tool == "iptables":
            commands = [
                "iptables -A INPUT -i lo -j ACCEPT",
                "iptables -A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
                "iptables -A INPUT -p tcp --dport 22 -j ACCEPT",
                "iptables -P INPUT DROP",
            ]
            fw_name = "iptables"
            files_aff = ["/etc/iptables/rules.v4"]
            rollback = "iptables -P INPUT ACCEPT"
        elif os_info.family == DistroFamily.FEDORA:
            commands = [
                "dnf install -y firewalld",
                "systemctl enable --now firewalld",
                "firewall-cmd --permanent --add-service=ssh",
                "firewall-cmd --reload",
            ]
            fw_name = "firewalld"
            files_aff = ["/etc/firewalld/firewalld.conf"]
            rollback = "systemctl stop firewalld"
        else:
            commands = [
                "apt-get update && apt-get install -y ufw",
                "ufw default deny incoming",
                "ufw default allow outgoing",
                "ufw allow OpenSSH",
                "ufw --force enable",
            ]
            fw_name = "UFW"
            files_aff = ["/etc/ufw/ufw.conf"]
            rollback = "ufw disable"

        summary_txt = (
            "Seules des chaînes NAT/Docker ont été détectées : aucun filtrage entrant actif sur la chaîne INPUT."
            if docker_only_warning
            else "Aucun pare-feu hôte actif n'a été confirmé pour filtrer les connexions entrantes."
        )

        findings.append(
            Finding(
                id="firewall-inactive",
                category="firewall",
                severity=Severity.HIGH,
                title=f"Pare-feu système inactif ou sans filtrage entrant ({fw_name})",
                summary=summary_txt,
                evidence="; ".join(evidence_parts) or "Aucun pare-feu actif détecté (droits root requis pour une vérification complète).",
                explanation=(
                    "Sans pare-feu local actif filtrant la chaîne INPUT, tout service écoutant sur 0.0.0.0 ou :: est "
                    "potentiellement joignable depuis le réseau local ou Internet."
                ),
                recommendation=f"Activer {fw_name} en autorisant d'abord les ports essentiels (SSH si serveur).",
                remediation=RemediationAction(
                    id="fix-enable-firewall",
                    title=f"Activer le pare-feu {fw_name} (SSH autorisé)",
                    description=f"Configure et active {fw_name} en bloquant le trafic entrant par défaut tout en conservant l'accès SSH.",
                    commands=commands,
                    files_affected=files_aff,
                    risk_level=RiskLevel.CRITICAL,
                    requires_root=True,
                    crash_warning=(
                        "ATTENTION : L'activation du pare-feu peut couper des services réseau "
                        "(HTTP, bases de données, VPN, SSH sur port personnalisé). Vérifiez vos ports avant !"
                    ),
                    rollback_hint=rollback,
                    dead_man_switch=True,
                ),
            )
        )

    return findings


def check_mac(executor: CommandExecutor, os_info: OSInfo) -> list[Finding]:
    """Check Mandatory Access Control (AppArmor on Ubuntu/Debian, SELinux on Fedora)."""
    findings: list[Finding] = []
    if os_info.family == DistroFamily.FEDORA or os_info.mac_system == "selinux":
        res = executor.run("getenforce 2>/dev/null || echo Unknown")
        mode = res.stdout.strip()
        if mode.lower() in ("permissive", "disabled"):
            findings.append(
                Finding(
                    id="mac-selinux-not-enforcing",
                    category="mac",
                    severity=Severity.HIGH if mode.lower() == "disabled" else Severity.MEDIUM,
                    title=f"SELinux n'est pas en mode Enforcing ({mode})",
                    summary="Le contrôle d'accès obligatoire SELinux est affaibli ou désactivé.",
                    evidence=f"getenforce => {mode}",
                    explanation=(
                        "SELinux confine les processus compromis même si un attaquant obtient "
                        "des droits élevés sur un service exposé."
                    ),
                    recommendation="Passer SELinux en mode Enforcing dans /etc/selinux/config.",
                    remediation=RemediationAction(
                        id="fix-selinux-enforcing",
                        title="Activer SELinux en mode Enforcing",
                        description="Passe SELinux en mode Enforcing immédiat et persistant.",
                        commands=[
                            "setenforce 1",
                            "sed -i 's/^SELINUX=.*/SELINUX=enforcing/' /etc/selinux/config",
                        ],
                        files_affected=["/etc/selinux/config"],
                        risk_level=RiskLevel.HIGH,
                        requires_root=True,
                        crash_warning=(
                            "Si SELinux était désactivé depuis longtemps, un ré-étiquetage complet au "
                            "redémarrage peut être nécessaire et certains services personnalisés peuvent être bloqués."
                        ),
                        rollback_hint="setenforce 0",
                    ),
                )
            )
    elif os_info.family in (DistroFamily.UBUNTU, DistroFamily.DEBIAN):
        enabled = (executor.read_file("/sys/module/apparmor/parameters/enabled") or "").strip()
        if enabled.upper() != "Y":
            findings.append(
                Finding(
                    id="mac-apparmor-disabled",
                    category="mac",
                    severity=Severity.MEDIUM,
                    title="AppArmor semble désactivé ou non chargé",
                    summary="Le module noyau AppArmor n'est pas actif.",
                    evidence=f"/sys/module/apparmor/parameters/enabled => {enabled or 'absent'}",
                    explanation="AppArmor limite les dégâts en cas de compromission d'une application (navigateur, serveur web, etc.).",
                    recommendation="Installer et activer le service apparmor.",
                    remediation=RemediationAction(
                        id="fix-enable-apparmor",
                        title="Installer et activer AppArmor",
                        description="Installe apparmor et apparmor-utils puis active le service systemd.",
                        commands=[
                            "apt-get update && apt-get install -y apparmor apparmor-utils",
                            "systemctl enable --now apparmor",
                        ],
                        files_affected=[],
                        risk_level=RiskLevel.MEDIUM,
                        requires_root=True,
                    ),
                )
            )
    return findings


def check_auto_updates(executor: CommandExecutor, os_info: OSInfo) -> list[Finding]:
    """Check whether automatic security updates are enabled."""
    findings: list[Finding] = []
    if os_info.family in (DistroFamily.UBUNTU, DistroFamily.DEBIAN):
        cfg = executor.read_file("/etc/apt/apt.conf.d/20auto-upgrades") or ""
        installed = executor.run("dpkg -s unattended-upgrades >/dev/null 2>&1 && echo yes || echo no")
        if "yes" not in installed.stdout or 'Unattended-Upgrade "1"' not in cfg:
            findings.append(
                Finding(
                    id="updates-unattended-disabled",
                    category="updates",
                    severity=Severity.MEDIUM,
                    title="Mises à jour de sécurité automatiques non activées (unattended-upgrades)",
                    summary="Les correctifs de sécurité APT ne s'installent pas automatiquement.",
                    evidence=f"installed={installed.stdout.strip()}, 20auto-upgrades={'présent' if cfg else 'absent'}",
                    explanation="Les failles critiques connues sont souvent exploitées quelques heures après leur publication.",
                    recommendation="Installer et activer unattended-upgrades.",
                    remediation=RemediationAction(
                        id="fix-unattended-upgrades",
                        title="Activer unattended-upgrades",
                        description="Installe et active les mises à jour automatiques de sécurité APT.",
                        commands=[
                            "apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y unattended-upgrades",
                            "printf 'APT::Periodic::Update-Package-Lists \"1\";\\nAPT::Periodic::Unattended-Upgrade \"1\";\\n' | tee /etc/apt/apt.conf.d/20auto-upgrades >/dev/null",
                        ],
                        files_affected=["/etc/apt/apt.conf.d/20auto-upgrades"],
                        risk_level=RiskLevel.LOW,
                        requires_root=True,
                    ),
                )
            )
    elif os_info.family == DistroFamily.FEDORA:
        res = executor.run(
            "systemctl is-enabled dnf-automatic.timer 2>/dev/null || "
            "systemctl is-enabled dnf5-automatic.timer 2>/dev/null || echo disabled"
        )
        if "enabled" not in res.stdout:
            findings.append(
                Finding(
                    id="updates-dnf-automatic-disabled",
                    category="updates",
                    severity=Severity.MEDIUM,
                    title="Mises à jour automatiques Fedora non activées (dnf-automatic)",
                    summary="Aucun timer dnf-automatic actif pour appliquer les correctifs de sécurité.",
                    evidence=f"timer status: {res.stdout.strip()}",
                    explanation="L'activation de dnf-automatic réduit la fenêtre d'exposition aux CVE connues.",
                    recommendation="Installer et activer dnf-automatic.timer.",
                    remediation=RemediationAction(
                        id="fix-dnf-automatic",
                        title="Activer dnf-automatic",
                        description="Installe dnf-automatic et active son timer systemd.",
                        commands=[
                            "dnf install -y dnf-automatic",
                            "systemctl enable --now dnf-automatic.timer || systemctl enable --now dnf5-automatic.timer",
                        ],
                        files_affected=["/etc/dnf/automatic.conf"],
                        risk_level=RiskLevel.LOW,
                        requires_root=True,
                    ),
                )
            )
    return findings


def check_kernel_sysctl(executor: CommandExecutor) -> list[Finding]:
    """Audit critical Linux kernel sysctl hardening flags."""
    findings: list[Finding] = []
    keys = [item[0] for item in EXPECTED_SYSCTL]
    res = executor.run("sysctl -n " + " ".join(keys) + " 2>/dev/null || true")
    # Safer per-key read to avoid alignment drift if a key is missing
    non_compliant: list[tuple[str, str, str, str, Severity]] = []
    for key, expected, desc, sev in EXPECTED_SYSCTL:
        key_res = executor.run(f"sysctl -n {key} 2>/dev/null")
        if not key_res.ok or not key_res.stdout.strip():
            continue
        actual = key_res.stdout.strip().splitlines()[0].strip()
        # For kptr_restrict and ptrace_scope, >= expected is compliant
        is_ok = False
        if key in ("kernel.kptr_restrict", "kernel.yama.ptrace_scope"):
            try:
                is_ok = int(actual) >= int(expected)
            except ValueError:
                is_ok = actual == expected
        else:
            is_ok = actual == expected
        if not is_ok:
            non_compliant.append((key, actual, expected, desc, sev))

    _ = res
    if non_compliant:
        severity_rank = {
            Severity.INFO: 0,
            Severity.LOW: 1,
            Severity.MEDIUM: 2,
            Severity.HIGH: 3,
            Severity.CRITICAL: 4,
        }
        highest_sev = max((item[4] for item in non_compliant), key=lambda s: severity_rank[s])
        evidence_lines = [f"{k} = {act} (recommandé: {exp})" for k, act, exp, _, _ in non_compliant]
        short_params = ", ".join(
            f"{k}={act} (recommandé: {exp})" for k, act, exp, _, _ in non_compliant[:4]
        )
        if len(non_compliant) > 4:
            short_params += f" (+{len(non_compliant) - 4})"
        sysctl_lines = "\\n".join(f"{k} = {exp}" for k, _, exp, _, _ in non_compliant)
        findings.append(
            Finding(
                id="kernel-sysctl-hardening",
                category="kernel",
                severity=highest_sev,
                title=f"{len(non_compliant)} paramètre(s) de durcissement noyau (sysctl) perfectible(s)",
                summary=f"Paramètre(s) non optimal(aux) : {short_params}.",
                evidence="\n".join(evidence_lines),
                explanation="\n".join(f"• {k} : {desc}" for k, _, _, desc, _ in non_compliant),
                recommendation="Appliquer les valeurs recommandées dans /etc/sysctl.d/99-sentinux-hardening.conf.",
                remediation=RemediationAction(
                    id="fix-kernel-sysctl",
                    title="Appliquer le profil de durcissement noyau sysctl",
                    description="Écrit les paramètres recommandés dans /etc/sysctl.d/99-sentinux-hardening.conf et recharge sysctl.",
                    commands=[
                        f"printf '{sysctl_lines}\\n' | tee /etc/sysctl.d/99-sentinux-hardening.conf >/dev/null",
                        "sysctl --system",
                    ],
                    files_affected=["/etc/sysctl.d/99-sentinux-hardening.conf"],
                    risk_level=RiskLevel.MEDIUM,
                    requires_root=True,
                    crash_warning=(
                        "ATTENTION : Sur certains PC utilisant des débogueurs (gdb/ptrace) ou du routage VPN complexe "
                        "(rp_filter), ces réglages peuvent perturber des outils réseau ou de débogage."
                    ),
                    rollback_hint="rm -f /etc/sysctl.d/99-sentinux-hardening.conf && sysctl --system",
                ),
            )
        )
    return findings


def check_permissions_and_users(executor: CommandExecutor) -> list[Finding]:
    """Audit sensitive file permissions, UID 0 accounts, and sudoers."""
    findings: list[Finding] = []

    # 1. Extra UID 0 users
    passwd = executor.read_file("/etc/passwd") or ""
    uid0_users: list[str] = []
    for line in passwd.splitlines():
        parts = line.split(":")
        if len(parts) >= 3 and parts[2] == "0":
            uid0_users.append(parts[0])
    extra_uid0 = [u for u in uid0_users if u != "root"]
    if extra_uid0:
        findings.append(
            Finding(
                id="users-extra-uid0",
                category="users",
                severity=Severity.CRITICAL,
                title=f"Compte(s) supplémentaire(s) avec UID 0 détecté(s) : {', '.join(extra_uid0)}",
                summary="Un ou plusieurs comptes non-root disposent de l'UID 0 (privilèges administrateur absolus).",
                evidence=f"Comptes UID 0 : {', '.join(uid0_users)}",
                explanation="Un compte secondaire avec UID 0 est fréquemment le signe d'une porte dérobée ou d'une mauvaise configuration grave.",
                recommendation="Vérifier immédiatement la légitimité de ces comptes et les verrouiller ou supprimer manuellement.",
            )
        )

    # 2. /etc/shadow permissions
    stat_res = executor.run("stat -c '%a %U:%G %n' /etc/shadow /etc/passwd /etc/gshadow 2>/dev/null")
    for line in stat_res.stdout.splitlines():
        parts = line.split()
        if len(parts) != 3:
            continue
        mode, owner, path = parts
        if path in ("/etc/shadow", "/etc/gshadow") and mode[-1] != "0":
            findings.append(
                Finding(
                    id=f"perm-{path.strip('/').replace('/', '-')}",
                    category="permissions",
                    severity=Severity.CRITICAL,
                    title=f"Permissions trop permissives sur {path} ({mode})",
                    summary=f"Le fichier sensible {path} est accessible aux autres utilisateurs.",
                    evidence=f"{path}: mode={mode}, owner={owner}",
                    explanation="Les empreintes de mots de passe système ne doivent jamais être lisibles par les utilisateurs standards.",
                    recommendation=f"Restreindre {path} en mode 640 (root:shadow ou root:root).",
                    remediation=RemediationAction(
                        id=f"fix-perm-{path.strip('/').replace('/', '-')}",
                        title=f"Sécuriser les permissions de {path}",
                        description=f"Applique chmod 640 sur {path}.",
                        commands=[f"chmod 640 {path}"],
                        files_affected=[path],
                        risk_level=RiskLevel.LOW,
                        requires_root=True,
                    ),
                )
            )

    # 3. User SSH directory & private key permissions (handles both invoking $SUDO_USER and $HOME)
    ssh_perm_res = executor.run(
        'dirs="$HOME/.ssh"; '
        'if [ -n "$SUDO_USER" ] && [ "$SUDO_USER" != "root" ]; then '
        'u_home=$(getent passwd "$SUDO_USER" 2>/dev/null | cut -d: -f6); '
        '[ -n "$u_home" ] && [ "$u_home" != "$HOME" ] && dirs="$u_home/.ssh $dirs"; '
        'fi; '
        'for d in $dirs; do '
        'if [ -d "$d" ]; then '
        'stat -c \'%a %n\' "$d" "$d/authorized_keys" "$d"/id_* 2>/dev/null || true; '
        'fi; done; true'
    )
    bad_ssh_perms: list[tuple[str, str, str]] = []
    for line in ssh_perm_res.stdout.splitlines():
        parts = line.split(None, 1)
        if len(parts) != 2:
            continue
        mode, path = parts
        if path.endswith(".pub"):
            continue
        if path.endswith("/.ssh") and mode != "700":
            bad_ssh_perms.append((path, mode, "700"))
        elif not path.endswith("/.ssh") and mode not in ("600", "400"):
            bad_ssh_perms.append((path, mode, "600"))

    if bad_ssh_perms:
        cmds = [f"chmod {expected} '{p}'" for p, _, expected in bad_ssh_perms]
        findings.append(
            Finding(
                id="perm-user-ssh-keys",
                category="permissions",
                severity=Severity.HIGH,
                title="Permissions trop larges sur ~/.ssh ou des clés privées",
                summary="Des fichiers de clés SSH personnels sont lisibles par le groupe ou d'autres utilisateurs.",
                evidence="\n".join(f"{p} : {m} (attendu {e})" for p, m, e in bad_ssh_perms),
                explanation="Des clés privées SSH mal protégées peuvent être copiées par un autre utilisateur local ou un processus compromis.",
                recommendation="Appliquer chmod 700 sur ~/.ssh et chmod 600 sur les clés privées / authorized_keys.",
                remediation=RemediationAction(
                    id="fix-user-ssh-perms",
                    title="Restreindre les permissions de ~/.ssh",
                    description="Applique les permissions strictes OpenSSH sur ~/.ssh et ses clés privées.",
                    commands=cmds,
                    files_affected=[p for p, _, _ in bad_ssh_perms],
                    risk_level=RiskLevel.LOW,
                    requires_root=False,
                ),
            )
        )

    # 4. NOPASSWD sudoers (when readable)
    sudoers_res = executor.run(
        "grep -rnE '^[^#].*NOPASSWD:[[:space:]]*ALL' /etc/sudoers /etc/sudoers.d/ 2>/dev/null || true"
    )
    if sudoers_res.stdout.strip():
        findings.append(
            Finding(
                id="users-sudo-nopasswd",
                category="users",
                severity=Severity.HIGH,
                title="Règle sudo NOPASSWD: ALL détectée",
                summary="Un utilisateur ou groupe peut exécuter n'importe quelle commande root sans mot de passe.",
                evidence=sudoers_res.stdout.strip()[:500],
                explanation=(
                    "Si une session utilisateur ou un script est compromis, l'attaquant peut "
                    "passer root instantanément sans connaître le mot de passe."
                ),
                recommendation="Exiger un mot de passe pour sudo ou limiter NOPASSWD aux seules commandes nécessaires via visudo.",
            )
        )

    return findings


def check_risky_services(executor: CommandExecutor) -> list[Finding]:
    """Inspect active systemd services for legacy or unnecessarily exposed daemons."""
    findings: list[Finding] = []
    res = executor.run(
        "systemctl list-units --type=service,socket --state=running,listening --no-pager --no-legend 2>/dev/null"
    )
    if not res.ok or not res.stdout.strip():
        return findings

    active_units: set[str] = set()
    for line in res.stdout.splitlines():
        match = re.match(r"^\s*([A-Za-z0-9@._-]+\.(?:service|socket))\b", line)
        if match:
            active_units.add(match.group(1))

    for unit, (severity, desc) in LEGACY_RISKY_SERVICES.items():
        if unit in active_units:
            findings.append(
                Finding(
                    id=f"service-{unit.replace('.', '-')}",
                    category="services",
                    severity=severity,
                    title=f"Service potentiellement risqué ou inutile actif : {unit}",
                    summary=desc,
                    evidence=f"Unité systemd active : {unit}",
                    explanation=f"Le service {unit} augmente la surface d'attaque réseau. {desc}",
                    recommendation=f"Si vous n'utilisez pas {unit}, désactivez-le avec systemctl disable --now {unit}.",
                    remediation=RemediationAction(
                        id=f"fix-disable-{unit.replace('.', '-')}",
                        title=f"Arrêter et désactiver {unit}",
                        description=f"Arrête immédiatement {unit} et empêche son démarrage automatique.",
                        commands=[f"systemctl disable --now {unit}"],
                        files_affected=[],
                        risk_level=RiskLevel.MEDIUM,
                        requires_root=True,
                        crash_warning=f"Arrêter {unit} coupera la fonctionnalité associée (ex. impression réseau ou partage).",
                        rollback_hint=f"systemctl enable --now {unit}",
                    ),
                )
            )

    return findings


def parse_cpu_vulnerabilities(output: str) -> list[tuple[str, str]]:
    """Parse `grep -H . /sys/devices/system/cpu/vulnerabilities/*` and return vulnerable entries."""
    hits: list[tuple[str, str]] = []
    for raw_line in output.splitlines():
        if ":" not in raw_line:
            continue
        path_part, status = raw_line.split(":", 1)
        vuln_name = path_part.rsplit("/", 1)[-1].strip()
        status_clean = status.strip()
        if vuln_name and status_clean.lower().startswith("vulnerable"):
            hits.append((vuln_name, status_clean))
    return hits


def check_cpu_vulnerabilities(executor: CommandExecutor, os_info: OSInfo) -> list[Finding]:
    """Deep-scan check: inspect Linux kernel CPU hardware vulnerability mitigations."""
    res = executor.run("grep -H . /sys/devices/system/cpu/vulnerabilities/* 2>/dev/null || true", timeout=8)
    hits = parse_cpu_vulnerabilities(res.stdout)
    if not hits:
        return []

    names = [name for name, _ in hits]
    evidence = "\n".join(f"{name}: {st}" for name, st in hits[:20])
    is_arm = (os_info.arch or "").strip().lower().startswith(("aarch64", "arm"))
    if is_arm:
        if os_info.package_manager == "apt":
            remed_cmds = ["apt-get update", "DEBIAN_FRONTEND=noninteractive apt-get upgrade -y"]
        elif os_info.package_manager == "dnf":
            remed_cmds = ["dnf upgrade -y kernel linux-firmware"]
        else:
            remed_cmds = []
        remed_title = "Mettre à jour le noyau Linux et le firmware ARM"
        remed_desc = (
            "Met à jour le noyau et les paquets firmware ARM distribués par l'OS "
            "(redémarrage requis ; les paquets intel/amd64-microcode ne s'appliquent pas sur ARM)."
        )
        expl = (
            "Les failles matérielles CPU sur ARM (Spectre, etc.) nécessitent un noyau Linux "
            "et un firmware ARM/bootloader à jour avec les mitigations noyau actives."
        )
        rec_txt = "Mettez à jour le noyau Linux et le firmware de la carte ARM (ex. `rpi-eeprom-update` sur Raspberry Pi)."
    else:
        if os_info.package_manager == "apt":
            remed_cmds = ["apt-get update", "DEBIAN_FRONTEND=noninteractive apt-get install -y intel-microcode amd64-microcode"]
        elif os_info.package_manager == "dnf":
            remed_cmds = ["dnf upgrade -y microcode_ctl linux-firmware"]
        else:
            remed_cmds = []
        remed_title = "Installer/mettre à jour les paquets de microcode CPU"
        remed_desc = "Met à jour les microcodes CPU distribués par la distribution (redémarrage requis)."
        expl = (
            "Les failles matérielles CPU (Spectre, MDS, Retbleed, Downfall, etc.) nécessitent des microcodes "
            "processeur à jour, un BIOS/UEFI récent et des mitigations noyau actives."
        )
        rec_txt = "Mettez à jour le microcode CPU, le noyau Linux et le BIOS/UEFI du constructeur."

    return [
        Finding(
            id="deep-cpu-hw-vulnerabilities",
            category="kernel",
            severity=Severity.MEDIUM,
            title=f"{len(hits)} vulnérabilité(s) matérielle(s) CPU non mitigée(s) ({', '.join(names[:4])})",
            summary=f"Le noyau Linux signale un état Vulnerable pour : {', '.join(names[:8])}.",
            evidence=evidence,
            explanation=expl,
            recommendation=rec_txt,
            remediation=RemediationAction(
                id="fix-cpu-microcode",
                title=remed_title,
                description=remed_desc,
                commands=remed_cmds,
                files_affected=[],
                risk_level=RiskLevel.MEDIUM,
                requires_root=True,
                crash_warning="Les nouvelles mitigations noyau/firmware ne prennent effet qu'après redémarrage complet de la machine.",
            )
            if remed_cmds
            else None,
        )
    ]


def parse_fwupdmgr_updates(output: str) -> list[str]:
    """Parse `fwupdmgr get-updates` output and return devices/versions with pending firmware updates."""
    low = output.lower()
    if not output.strip() or "no upgrades" in low or "no updates available" in low:
        return []
    updates: list[str] = []
    current_device = ""
    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line or line.startswith(("Devices with no available", "Metadata", "─", "═")):
            continue
        if not raw_line.startswith((" ", "\t", "│", "├", "└")) and ":" not in line and len(line) > 3:
            current_device = line
        elif any(k in line.lower() for k in ("new version:", "update version:", "upgrade available")):
            label = f"{current_device} -> {line}" if current_device else line
            updates.append(label)
    return updates


def parse_rpi_eeprom_update(output: str) -> str | None:
    """Parse read-only `rpi-eeprom-update` status and return update summary if an EEPROM update is pending."""
    low = (output or "").lower()
    if "update available" not in low:
        return None
    current = ""
    latest = ""
    for line in output.splitlines():
        s = line.strip()
        if s.upper().startswith("CURRENT:"):
            current = s.split(":", 1)[1].strip()
        elif s.upper().startswith("LATEST:"):
            latest = s.split(":", 1)[1].strip()
    if current and latest:
        return f"EEPROM bootloader : {current} -> {latest}"
    return "Mise à jour bootloader EEPROM Raspberry Pi disponible"


def check_firmware_updates(executor: CommandExecutor) -> list[Finding]:
    """Deep-scan check: query LVFS/fwupd (x86/UEFI) and `rpi-eeprom-update` (Raspberry Pi) read-only."""
    findings: list[Finding] = []

    if executor.command_exists("fwupdmgr"):
        res = executor.run("fwupdmgr get-updates --no-unreported-check 2>/dev/null || true", timeout=20)
        updates = parse_fwupdmgr_updates(res.stdout)
        if updates:
            findings.append(
                Finding(
                    id="deep-firmware-updates",
                    category="firmware",
                    severity=Severity.MEDIUM,
                    title=f"{len(updates)} mise(s) à jour firmware (BIOS/UEFI/matériel) disponible(s) via fwupd",
                    summary=updates[0],
                    evidence="\n".join(updates[:15]),
                    explanation=(
                        "Des mises à jour firmware officielles LVFS corrigent des failles bas niveau dans le BIOS/UEFI, "
                        "le contrôleur Thunderbolt, les SSD NVMe ou la puce TPM."
                    ),
                    recommendation="Vérifiez les notes de version puis appliquez les mises à jour avec `fwupdmgr update` (sur secteur).",
                    remediation=RemediationAction(
                        id="fix-fwupdmgr-update",
                        title="Appliquer les mises à jour firmware via fwupdmgr",
                        description="Déploie les mises à jour firmware détectées par fwupd (peut nécessiter un redémarrage).",
                        commands=["fwupdmgr refresh --force || true", "fwupdmgr update -y"],
                        files_affected=[],
                        risk_level=RiskLevel.HIGH,
                        requires_root=True,
                        crash_warning="Branchez impérativement le PC sur secteur avant toute mise à jour BIOS/UEFI et ne l'éteignez pas pendant le flash.",
                    ),
                )
            )

    if executor.command_exists("rpi-eeprom-update"):
        # Strictly read-only status probe (NEVER pass -a during audit)
        rpi_res = executor.run("LC_ALL=C rpi-eeprom-update 2>/dev/null || true", timeout=15)
        rpi_summary = parse_rpi_eeprom_update(rpi_res.stdout)
        if rpi_summary:
            findings.append(
                Finding(
                    id="deep-rpi-eeprom-updates",
                    category="firmware",
                    severity=Severity.MEDIUM,
                    title="Mise à jour firmware bootloader EEPROM Raspberry Pi disponible",
                    summary=rpi_summary,
                    evidence="\n".join(ln.strip() for ln in rpi_res.stdout.splitlines()[:12] if ln.strip()),
                    explanation=(
                        "Le bootloader EEPROM des Raspberry Pi 4/5 reçoit régulièrement des correctifs "
                        "de sécurité, stabilité USB/NVMe et gestion d'alimentation."
                    ),
                    recommendation="Appliquez la mise à jour avec `sudo rpi-eeprom-update -a` puis redémarrez le Raspberry Pi.",
                    remediation=RemediationAction(
                        id="fix-rpi-eeprom-update",
                        title="Mettre à jour le bootloader EEPROM Raspberry Pi",
                        description="Programme la mise à jour EEPROM officielle au prochain redémarrage.",
                        commands=["rpi-eeprom-update -a"],
                        files_affected=[],
                        risk_level=RiskLevel.HIGH,
                        requires_root=True,
                        crash_warning="Assurez-vous que l'alimentation du Raspberry Pi est stable avant le redémarrage qui flashera l'EEPROM.",
                    ),
                )
            )

    return findings


def check_world_writable_system_files(executor: CommandExecutor) -> list[Finding]:
    """Deep-scan check: detect world-writable files or non-sticky directories in sensitive system trees."""
    res = executor.run(
        "find /etc /usr/local /opt /var/www -xdev "
        "\\( -type f -perm -0002 -o -type d -perm -0002 ! -perm -1000 \\) "
        "2>/dev/null | head -n 60",
        timeout=30,
    )
    hits = [ln.strip() for ln in res.stdout.splitlines() if ln.strip()]
    if not hits:
        return []

    cmds = [f"chmod o-w {shlex.quote(p)}" for p in hits[:20]]
    return [
        Finding(
            id="deep-world-writable-system",
            category="permissions",
            severity=Severity.HIGH,
            title=f"{len(hits)} fichier(s)/dossier(s) système modifiable(s) par tous (world-writable)",
            summary=f"Chemins exposés : {', '.join(hits[:5])}",
            evidence="\n".join(hits[:25]),
            explanation=(
                "Des fichiers ou répertoires modifiables par n'importe quel utilisateur dans `/etc`, `/usr/local`, "
                "`/opt` ou `/var/www` permettent l'altération de configuration ou l'injection de code malveillant."
            ),
            recommendation="Retirez la permission d'écriture aux autres utilisateurs (`chmod o-w`) sur ces chemins.",
            remediation=RemediationAction(
                id="fix-world-writable-system",
                title="Retirer le droit d'écriture global (o-w) sur les chemins système exposés",
                description="Applique `chmod o-w` sur les fichiers/dossiers world-writable détectés.",
                commands=cmds,
                files_affected=hits[:20],
                risk_level=RiskLevel.MEDIUM,
                requires_root=True,
                crash_warning="Vérifiez qu'aucune application locale ne dépend de droits d'écriture partagés avant exécution.",
            ),
        )
    ]


def check_deep_kernel_and_audit_posture(executor: CommandExecutor, os_info: OSInfo) -> list[Finding]:
    """Deep-scan check: core dumps for SUID binaries, kernel lockdown mode, and auditd status."""
    findings: list[Finding] = []

    suid_dump = (executor.read_file("/proc/sys/fs/suid_dumpable") or "").strip()
    if suid_dump and suid_dump != "0":
        findings.append(
            Finding(
                id="deep-suid-dumpable",
                category="kernel",
                severity=Severity.MEDIUM,
                title=f"Core dumps de processus privilégiés autorisés (fs.suid_dumpable={suid_dump})",
                summary="Les binaires SUID peuvent générer des core dumps contenant des secrets en mémoire.",
                evidence=f"/proc/sys/fs/suid_dumpable = {suid_dump} (attendu : 0)",
                explanation=(
                    "Lorsque `fs.suid_dumpable` est différent de 0, un crash de binaire privilégié peut écrire "
                    "sa mémoire (mots de passe, clés, jetons) sur disque."
                ),
                recommendation="Définir `fs.suid_dumpable = 0` dans `/etc/sysctl.d/99-sentinux-hardening.conf`.",
                remediation=RemediationAction(
                    id="fix-suid-dumpable",
                    title="Désactiver les core dumps pour les binaires SUID",
                    description="Configure `fs.suid_dumpable = 0` de façon persistante via sysctl.",
                    commands=[
                        "echo 'fs.suid_dumpable = 0' >> /etc/sysctl.d/99-sentinux-hardening.conf",
                        "sysctl -w fs.suid_dumpable=0",
                    ],
                    files_affected=["/etc/sysctl.d/99-sentinux-hardening.conf"],
                    risk_level=RiskLevel.LOW,
                    requires_root=True,
                ),
            )
        )

    auditd_res = executor.run("systemctl is-active auditd 2>/dev/null || true", timeout=6)
    auditd_state = auditd_res.stdout.strip().lower()
    if auditd_state != "active":
        install_cmds = (
            ["apt-get update", "DEBIAN_FRONTEND=noninteractive apt-get install -y auditd", "systemctl enable --now auditd"]
            if os_info.package_manager == "apt"
            else (["dnf install -y audit", "systemctl enable --now auditd"] if os_info.package_manager == "dnf" else [])
        )
        findings.append(
            Finding(
                id="deep-auditd-inactive",
                category="services",
                severity=Severity.LOW,
                title="Journalisation d'audit noyau (auditd) inactive ou non installée",
                summary=f"État du service auditd : {auditd_state or 'non installé'}.",
                evidence=f"systemctl is-active auditd -> {auditd_state or 'inactive/not-found'}",
                explanation=(
                    "Sans `auditd`, les accès sensibles (modifications `/etc/passwd`, appels `sudo`, exécutions suspectes) "
                    "ne disposent pas d'une piste d'audit noyau dédiée en cas d'incident."
                ),
                recommendation="Installez et activez `auditd` (fortement recommandé sur les serveurs et postes sensibles).",
                remediation=RemediationAction(
                    id="fix-enable-auditd",
                    title="Installer et activer le démon d'audit noyau auditd",
                    description="Installe et démarre `auditd` pour tracer les événements de sécurité critiques.",
                    commands=install_cmds,
                    files_affected=[],
                    risk_level=RiskLevel.LOW,
                    requires_root=True,
                )
                if install_cmds
                else None,
            )
        )

    return findings


def run_hardening_collectors(
    executor: CommandExecutor,
    os_info: OSInfo,
    *,
    deep_scan: bool = False,
) -> list[Finding]:
    """Run all deterministic system hardening checks (plus deep probes when deep_scan=True)."""
    findings: list[Finding] = []
    findings.extend(check_ssh_hardening(executor, os_info))
    findings.extend(check_firewall(executor, os_info))
    findings.extend(check_mac(executor, os_info))
    findings.extend(check_auto_updates(executor, os_info))
    findings.extend(check_kernel_sysctl(executor))
    findings.extend(check_permissions_and_users(executor))
    findings.extend(check_risky_services(executor))
    if deep_scan:
        findings.extend(check_cpu_vulnerabilities(executor, os_info))
        findings.extend(check_firmware_updates(executor))
        findings.extend(check_world_writable_system_files(executor))
        findings.extend(check_deep_kernel_and_audit_posture(executor, os_info))
    return findings
