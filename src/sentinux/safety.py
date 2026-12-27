"""Safety guardrails, explicit risk disclaimers, and command validation."""

from __future__ import annotations

import re
from dataclasses import dataclass

from sentinux.models import RiskLevel

AUDIT_RISK_WARNING_FR = (
    "AVERTISSEMENT — LECTURE SEULE & RISQUES SYSTÈME :\n"
    "• Sentinux fonctionne strictement en LECTURE SEULE : l'application ne modifie JAMAIS "
    "votre système, vos paquets ou vos fichiers de configuration.\n"
    "• L'audit profond et l'inspection réseau peuvent solliciter le CPU/mémoire ou demander sudo.\n"
    "• Pour corriger un problème, Sentinux/IA génère un script Bash commenté que VOUS relisez "
    "et exécutez manuellement : des modifications SSH/pare-feu/noyau peuvent planter le PC "
    "ou couper un accès si elles sont inadaptées."
)

REMEDIATION_RISK_WARNING_FR = (
    "ATTENTION — SCRIPT DE CORRECTION À EXÉCUTER MANUELLEMENT :\n"
    "Sentinux n'applique aucune modification automatique.\n"
    "Relisez attentivement chaque commande du script généré avant de le lancer avec sudo :\n"
    "toute modification sur SSH, le pare-feu, sysctl ou les paquets peut planter le PC "
    "ou couper votre connexion distante. Le script simule par défaut : lancez-le d'abord sans option avant d'utiliser --apply."
)

# Catastrophic command patterns that must ALWAYS be blocked even if proposed by an AI.
BLOCKED_COMMAND_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\brm\s+(-[a-zA-Z]*[rf][a-zA-Z]*\s+)*(/\s*$|/\*|--no-preserve-root)"), "Suppression récursive de la racine interdite"),
    (re.compile(r"\bmkfs(\.[a-z0-9]+)?\b"), "Formatage de disque (mkfs) interdit"),
    (re.compile(r"\bdd\b.*\bof=/dev/(sd|nvme|vd|hd|xvd|mmcblk)"), "Écriture directe sur périphérique bloc (dd) interdite"),
    (re.compile(r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:"), "Fork bomb détectée"),
    (re.compile(r"\b(shutdown|poweroff|halt|init\s+0)\b"), "Arrêt brutal du système interdit dans un correctif"),
    (re.compile(r"\bchmod\s+(-R\s+)?777\s+/"), "chmod 777 sur la racine ou dossier système interdit"),
    (re.compile(r"\b(curl|wget)\b.*\|\s*(sh|bash|zsh)\b"), "Exécution directe d'un script distant (curl|bash) interdite"),
    (re.compile(r">\s*/dev/(sd|nvme|vd|hd)"), "Redirection vers un disque brut interdite"),
]

# High/critical impact patterns that elevate risk and require extra caution or dead-man's switch.
CRITICAL_IMPACT_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"/etc/ssh/sshd_config|\bsshd\b"), "Modification de la configuration SSH (risque de perte d'accès distant)"),
    (re.compile(r"\b(ufw|firewall-cmd|nft|iptables|ip6tables)\b"), "Modification du pare-feu (risque de coupure réseau)"),
    (re.compile(r"/etc/sudoers|\bvisudo\b|/etc/pam\.d/"), "Modification sudo/PAM (risque de blocage d'authentification)"),
    (re.compile(r"/etc/fstab|/boot/|update-grub|grub2-mkconfig"), "Modification du démarrage ou du montage disque (risque de non-démarrage)"),
]

HIGH_IMPACT_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\b(apt|apt-get|dnf|yum|dpkg|rpm)\b.*(upgrade|install|remove|purge|autoremove)"), "Modification de paquets système"),
    (re.compile(r"\bsystemctl\s+(disable|stop|mask|restart)\b"), "Arrêt ou désactivation d'un service systemd"),
    (re.compile(r"\bsysctl\b|/etc/sysctl"), "Modification de paramètres noyau (sysctl)"),
    (re.compile(r"\b(setenforce|aa-enforce|semanage)\b"), "Modification de la politique SELinux/AppArmor"),
]


@dataclass(frozen=True)
class CommandSafetyVerdict:
    allowed: bool
    risk_level: RiskLevel
    reasons: list[str]
    needs_dead_man_switch: bool = False


def evaluate_command_safety(command: str) -> CommandSafetyVerdict:
    """Inspect a shell command and classify whether it is safe to propose/run."""
    cmd = command.strip()
    if not cmd:
        return CommandSafetyVerdict(
            allowed=False,
            risk_level=RiskLevel.CRITICAL,
            reasons=["Commande vide"],
        )

    for pattern, reason in BLOCKED_COMMAND_PATTERNS:
        if pattern.search(cmd):
            return CommandSafetyVerdict(
                allowed=False,
                risk_level=RiskLevel.CRITICAL,
                reasons=[f"BLOQUÉ : {reason}"],
            )

    reasons: list[str] = []
    risk = RiskLevel.LOW
    needs_dms = False

    for pattern, reason in CRITICAL_IMPACT_PATTERNS:
        if pattern.search(cmd):
            risk = RiskLevel.CRITICAL
            reasons.append(reason)
            if "SSH" in reason or "pare-feu" in reason:
                needs_dms = True

    if risk != RiskLevel.CRITICAL:
        for pattern, reason in HIGH_IMPACT_PATTERNS:
            if pattern.search(cmd):
                risk = RiskLevel.HIGH
                reasons.append(reason)

    if not reasons:
        if any(tok in cmd for tok in ("chmod ", "chown ", "/etc/", "tee ")):
            risk = RiskLevel.MEDIUM
            reasons.append("Modification de permissions ou de fichier de configuration")

    return CommandSafetyVerdict(
        allowed=True,
        risk_level=risk,
        reasons=reasons,
        needs_dead_man_switch=needs_dms,
    )


def validate_command_list(commands: list[str]) -> CommandSafetyVerdict:
    """Evaluate a list of commands and return the strictest combined verdict."""
    if not commands:
        return CommandSafetyVerdict(allowed=False, risk_level=RiskLevel.LOW, reasons=["Aucune commande"])

    rank = {
        RiskLevel.LOW: 0,
        RiskLevel.MEDIUM: 1,
        RiskLevel.HIGH: 2,
        RiskLevel.CRITICAL: 3,
    }
    highest = RiskLevel.LOW
    all_reasons: list[str] = []
    dms = False

    for cmd in commands:
        verdict = evaluate_command_safety(cmd)
        if not verdict.allowed:
            return verdict
        if rank[verdict.risk_level] > rank[highest]:
            highest = verdict.risk_level
        all_reasons.extend(verdict.reasons)
        dms = dms or verdict.needs_dead_man_switch

    deduped = list(dict.fromkeys(all_reasons))
    return CommandSafetyVerdict(
        allowed=True,
        risk_level=highest,
        reasons=deduped,
        needs_dead_man_switch=dms,
    )
