"""Package update and CVE vulnerability collector (APT/dpkg, DNF/rpm + OSV.dev)."""

from __future__ import annotations

import re

import httpx

from sentinux.executors.base import CommandExecutor
from sentinux.models import (
    DistroFamily,
    Finding,
    OSInfo,
    PackageVulnerability,
    RemediationAction,
    RiskLevel,
    Severity,
)

# High-value security packages prioritized for fast OSV.dev batch queries.
PRIORITY_PACKAGES = {
    "openssl",
    "libssl3",
    "libssl3t64",
    "openssh-server",
    "openssh-client",
    "openssh",
    "sudo",
    "glibc",
    "libc6",
    "systemd",
    "curl",
    "libcurl4",
    "nginx",
    "apache2",
    "httpd",
    "python3",
    "docker.io",
    "docker-ce",
    "containerd",
    "podman",
    "postgresql",
    "mariadb-server",
    "mysql-server",
    "redis-server",
    "samba",
    "cups",
    "cups-browsed",
    "xz-utils",
    "xz",
    "zlib1g",
    "zlib",
    "bind9",
    "postfix",
    "exim4",
    "firefox",
    "chromium",
    "bash",
    "gnupg",
    "git",
    "polkitd",
    "polkit",
    "kernel",
}

OSV_ECOSYSTEM_MAP: dict[DistroFamily, str] = {
    DistroFamily.UBUNTU: "Ubuntu",
    DistroFamily.DEBIAN: "Debian",
    DistroFamily.FEDORA: "Fedora",
}


def parse_apt_upgradable(output: str) -> tuple[list[str], list[str]]:
    """Parse `apt list --upgradable` into (all_upgradable, security_upgradable)."""
    all_pkgs: list[str] = []
    sec_pkgs: list[str] = []
    for line in output.splitlines():
        line = line.strip()
        if not line or line.startswith("Listing") or "/" not in line:
            continue
        pkg_name = line.split("/", 1)[0].strip()
        all_pkgs.append(pkg_name)
        if "-security" in line.lower() or "security" in line.lower():
            sec_pkgs.append(pkg_name)
    return all_pkgs, sec_pkgs


def parse_dnf_updates(output: str) -> list[str]:
    """Parse `dnf check-update` output lines into package names."""
    pkgs: list[str] = []
    for line in output.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith(("Last metadata", "Updating", "Obsoleting")):
            continue
        parts = stripped.split()
        if len(parts) >= 3 and "." in parts[0]:
            pkgs.append(parts[0].split(".", 1)[0])
    return pkgs


def parse_installed_packages(output: str) -> dict[str, str]:
    """Parse tab-separated `name\\tversion` package list."""
    pkgs: dict[str, str] = {}
    for line in output.splitlines():
        if "\t" not in line:
            continue
        name, version = line.split("\t", 1)
        name = name.strip()
        version = version.strip()
        if name and version:
            pkgs[name] = version
    return pkgs


def query_osv_vulnerabilities(
    packages: dict[str, str],
    family: DistroFamily,
    *,
    timeout: float = 15.0,
) -> tuple[list[PackageVulnerability], str | None]:
    """Query OSV.dev batch API for known CVEs in installed security-critical packages."""
    ecosystem = OSV_ECOSYSTEM_MAP.get(family)
    if not ecosystem or not packages:
        return [], None

    selected: list[tuple[str, str]] = [
        (name, ver) for name, ver in packages.items() if name in PRIORITY_PACKAGES
    ]
    # Add linux-image-* packages on Ubuntu/Debian
    for name, ver in packages.items():
        if name.startswith("linux-image-") and len(selected) < 60:
            selected.append((name, ver))

    if not selected:
        selected = list(packages.items())[:40]
    else:
        selected = selected[:60]

    queries = [
        {"package": {"name": name, "ecosystem": ecosystem}, "version": ver}
        for name, ver in selected
    ]

    try:
        with httpx.Client(timeout=timeout) as client:
            resp = client.post("https://api.osv.dev/v1/querybatch", json={"queries": queries})
            resp.raise_for_status()
            payload = resp.json()
    except Exception as exc:
        return [], f"Consultation OSV.dev indisponible (mode hors-ligne ou erreur réseau) : {exc}"

    results = payload.get("results", [])
    vulns: list[PackageVulnerability] = []
    seen: set[tuple[str, str]] = set()

    for (pkg_name, pkg_ver), entry in zip(selected, results, strict=False):
        for vuln in entry.get("vulns", [])[:5]:
            vid = vuln.get("id", "UNKNOWN")
            key = (pkg_name, vid)
            if key in seen:
                continue
            seen.add(key)
            summary = vuln.get("summary") or f"Vulnérabilité connue ({vid}) sur {pkg_name}"
            sev = _infer_osv_severity(vuln)
            vulns.append(
                PackageVulnerability(
                    package_name=pkg_name,
                    installed_version=pkg_ver,
                    cve_id=vid,
                    severity=sev,
                    summary=summary,
                )
            )

    return vulns, None


def _infer_osv_severity(vuln: dict) -> Severity:
    db_sev = str(vuln.get("database_specific", {}).get("severity", "")).upper()
    if "CRITICAL" in db_sev:
        return Severity.CRITICAL
    if "HIGH" in db_sev:
        return Severity.HIGH
    if "MODERATE" in db_sev or "MEDIUM" in db_sev:
        return Severity.MEDIUM
    if "LOW" in db_sev:
        return Severity.LOW
    text = str(vuln.get("summary", "")).lower()
    if any(w in text for w in ("remote code execution", "rce", "privilege escalation", "arbitrary code")):
        return Severity.CRITICAL
    if any(w in text for w in ("bypass", "overflow", "use-after-free", "injection")):
        return Severity.HIGH
    return Severity.MEDIUM


def collect_package_audit(
    executor: CommandExecutor,
    os_info: OSInfo,
    *,
    include_cve_lookup: bool = True,
) -> tuple[list[Finding], list[PackageVulnerability], list[str]]:
    """Collect outdated packages, security updates, and optional OSV CVE matches."""
    findings: list[Finding] = []
    vulns: list[PackageVulnerability] = []
    notes: list[str] = []
    installed: dict[str, str] = {}

    if os_info.package_manager == "apt":
        inst_res = executor.run("dpkg-query -W -f='${Package}\\t${Version}\\n' 2>/dev/null")
        if inst_res.ok:
            installed = parse_installed_packages(inst_res.stdout)

        upd_res = executor.run("apt list --upgradable 2>/dev/null")
        if upd_res.ok:
            all_upd, sec_upd = parse_apt_upgradable(upd_res.stdout)
            if sec_upd:
                sample = ", ".join(sec_upd[:15])
                findings.append(
                    Finding(
                        id="pkg-apt-security-updates",
                        category="packages",
                        severity=Severity.HIGH,
                        title=f"{len(sec_upd)} mise(s) à jour de sécurité APT en attente",
                        summary=f"Des correctifs de sécurité sont disponibles pour : {sample}",
                        evidence=f"Total évolutifs: {len(all_upd)} | Sécurité: {len(sec_upd)} ({sample})",
                        explanation=(
                            "Les paquets non mis à jour exposent la machine à des failles publiques "
                            "connues et activement exploitées."
                        ),
                        recommendation="Appliquer les mises à jour APT dès que possible.",
                        remediation=RemediationAction(
                            id="fix-apt-upgrade",
                            title="Installer les mises à jour APT",
                            description="Actualise l'index APT et installe les mises à jour de paquets en attente.",
                            commands=[
                                "apt-get update",
                                "DEBIAN_FRONTEND=noninteractive apt-get upgrade -y",
                            ],
                            files_affected=[],
                            risk_level=RiskLevel.HIGH,
                            requires_root=True,
                            crash_warning=(
                                "Une mise à jour système (noyau, pilotes GPU, services) peut redémarrer "
                                "des services actifs ou nécessiter un redémarrage du PC."
                            ),
                            rollback_hint="Consulter /var/log/apt/history.log pour identifier les paquets mis à jour.",
                        ),
                    )
                )
            elif all_upd:
                sample = ", ".join(all_upd[:15])
                findings.append(
                    Finding(
                        id="pkg-apt-pending-updates",
                        category="packages",
                        severity=Severity.MEDIUM if len(all_upd) > 15 else Severity.LOW,
                        title=f"{len(all_upd)} paquet(s) APT à mettre à jour",
                        summary=f"Des mises à jour logicielles sont disponibles ({sample}).",
                        evidence=f"Paquets évolutifs : {sample}",
                        explanation="Garder les logiciels à jour corrige bugs et failles de sécurité mineures.",
                        recommendation="Lancer `sudo apt update && sudo apt upgrade`.",
                        remediation=RemediationAction(
                            id="fix-apt-upgrade",
                            title="Mettre à jour les paquets APT",
                            description="Met à jour les paquets installés via apt-get.",
                            commands=[
                                "apt-get update",
                                "DEBIAN_FRONTEND=noninteractive apt-get upgrade -y",
                            ],
                            files_affected=[],
                            risk_level=RiskLevel.MEDIUM,
                            requires_root=True,
                        ),
                    )
                )

    elif os_info.package_manager == "dnf":
        inst_res = executor.run("rpm -qa --qf '%{NAME}\\t%{VERSION}-%{RELEASE}\\n' 2>/dev/null")
        if inst_res.ok:
            installed = parse_installed_packages(inst_res.stdout)

        sec_res = executor.run("dnf check-update --security -q 2>/dev/null || true")
        sec_upd = parse_dnf_updates(sec_res.stdout)
        if sec_upd:
            sample = ", ".join(sec_upd[:15])
            findings.append(
                Finding(
                    id="pkg-dnf-security-updates",
                    category="packages",
                    severity=Severity.HIGH,
                    title=f"{len(sec_upd)} mise(s) à jour de sécurité DNF en attente",
                    summary=f"Correctifs de sécurité disponibles sur Fedora : {sample}",
                    evidence=f"Paquets sécurité : {sample}",
                    explanation="Installer les avis de sécurité DNF corrige les CVE publiées pour Fedora.",
                    recommendation="Exécuter `sudo dnf upgrade --security -y`.",
                    remediation=RemediationAction(
                        id="fix-dnf-security-upgrade",
                        title="Installer les mises à jour de sécurité DNF",
                        description="Applique uniquement les correctifs de sécurité Fedora.",
                        commands=["dnf upgrade --security -y"],
                        files_affected=[],
                        risk_level=RiskLevel.HIGH,
                        requires_root=True,
                        crash_warning="Peut redémarrer des services ou mettre à jour le noyau.",
                        rollback_hint="dnf history undo last",
                    ),
                )
            )
    else:
        notes.append("Gestionnaire de paquets non reconnu (seuls APT et DNF sont supportés nativement).")

    # Also check if a reboot is required after kernel/libc updates
    if executor.file_exists("/var/run/reboot-required"):
        pkgs_reboot = (executor.read_file("/var/run/reboot-required.pkgs") or "").strip()
        findings.append(
            Finding(
                id="pkg-reboot-required",
                category="updates",
                severity=Severity.MEDIUM,
                title="Redémarrage requis pour activer les correctifs noyau/système",
                summary="Des mises à jour critiques ont été installées mais l'ancien noyau ou anciennes bibliothèques tournent encore.",
                evidence=pkgs_reboot or "/var/run/reboot-required présent",
                explanation="Tant que la machine n'a pas redémarré, les failles du noyau déjà corrigées sur disque restent actives en mémoire.",
                recommendation="Planifier un redémarrage propre du PC ou du serveur.",
            )
        )

    if include_cve_lookup and installed:
        vulns, osv_note = query_osv_vulnerabilities(installed, os_info.family)
        if osv_note:
            notes.append(osv_note)
        if vulns:
            crit_or_high = [v for v in vulns if v.severity in (Severity.CRITICAL, Severity.HIGH)]
            sev = Severity.CRITICAL if any(v.severity == Severity.CRITICAL for v in vulns) else (
                Severity.HIGH if crit_or_high else Severity.MEDIUM
            )
            pkg_names = sorted({v.package_name for v in vulns})
            cve_ids = sorted({v.cve_id for v in vulns})[:20]
            evidence_lines = [
                f"{v.package_name} ({v.installed_version}) -> {v.cve_id} [{v.severity.value}] : {v.summary[:100]}"
                for v in vulns[:15]
            ]
            upgrade_cmd = (
                [f"apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install --only-upgrade -y {' '.join(pkg_names[:20])}"]
                if os_info.package_manager == "apt"
                else [f"dnf upgrade -y {' '.join(pkg_names[:20])}"]
            )
            findings.append(
                Finding(
                    id="pkg-cve-matches",
                    category="packages",
                    severity=sev,
                    title=f"{len(vulns)} vulnérabilité(s) connue(s) (OSV/CVE) détectée(s) sur {len(pkg_names)} paquet(s)",
                    summary=f"Paquets concernés : {', '.join(pkg_names[:10])}",
                    evidence="\n".join(evidence_lines),
                    explanation=(
                        "Le croisement des versions installées avec la base publique OSV.dev indique "
                        "des avis de sécurité correspondants. Certains correctifs peuvent être rétroportés "
                        "par la distribution : vérifiez les mises à jour disponibles."
                    ),
                    recommendation="Mettre à jour en priorité les paquets listés via le gestionnaire de paquets officiel.",
                    cve_ids=cve_ids,
                    remediation=RemediationAction(
                        id="fix-vulnerable-packages",
                        title="Mettre à jour les paquets affectés par des CVE",
                        description="Met à jour les paquets signalés depuis les dépôts officiels de la distribution.",
                        commands=upgrade_cmd,
                        files_affected=[],
                        risk_level=RiskLevel.HIGH,
                        requires_root=True,
                        crash_warning="La mise à jour de bibliothèques système ou services peut provoquer un redémarrage de service.",
                    ),
                )
            )

    # Clean regex usage for safety check
    _ = re
    return findings, vulns, notes
