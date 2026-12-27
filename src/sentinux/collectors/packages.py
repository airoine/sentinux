"""Package update and CVE vulnerability collector (APT/dpkg, DNF/rpm + OSV.dev)."""

from __future__ import annotations

import re
import shlex
import time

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
    deep_scan: bool = False,
    batch_size: int = 200,
    executor: CommandExecutor | None = None,
    stats_out: dict[str, int] | None = None,
) -> tuple[list[PackageVulnerability], str | None]:
    """Query OSV.dev batch API for known CVEs.

    Standard mode checks up to 60 prioritized security packages in a single request.
    Deep scan mode queries 100% of installed packages across paginated batches.
    """
    ecosystem = OSV_ECOSYSTEM_MAP.get(family)
    if not ecosystem or not packages:
        if stats_out is not None:
            stats_out["packages_osv_checked"] = 0
        return [], None

    if deep_scan:
        selected: list[tuple[str, str]] = sorted(packages.items())
    else:
        selected = [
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

    if stats_out is not None:
        stats_out["packages_osv_checked"] = len(selected)

    eff_batch = max(1, min(batch_size, 500))
    chunks = [selected[i : i + eff_batch] for i in range(0, len(selected), eff_batch)]
    vulns: list[PackageVulnerability] = []
    seen: set[tuple[str, str]] = set()
    total_batches = len(chunks)

    try:
        with httpx.Client(timeout=timeout) as client:
            for b_idx, chunk in enumerate(chunks, 1):
                queries = [
                    {"package": {"name": name, "ecosystem": ecosystem}, "version": ver}
                    for name, ver in chunk
                ]
                t0 = time.perf_counter()
                resp = client.post("https://api.osv.dev/v1/querybatch", json={"queries": queries})
                resp.raise_for_status()
                payload = resp.json()
                dur_ms = int((time.perf_counter() - t0) * 1000)

                results = payload.get("results", [])
                batch_hits = 0
                for (pkg_name, pkg_ver), entry in zip(chunk, results, strict=False):
                    for vuln in entry.get("vulns", [])[:5]:
                        vid = vuln.get("id", "UNKNOWN")
                        key = (pkg_name, vid)
                        if key in seen:
                            continue
                        seen.add(key)
                        batch_hits += 1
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

                if executor is not None:
                    mode_tag = "deep" if deep_scan else "standard"
                    executor.record_external_event(
                        kind="api",
                        command=f"POST https://api.osv.dev/v1/querybatch ({ecosystem}, batch {b_idx}/{total_batches}, {len(chunk)} pkgs, {mode_tag})",
                        duration_ms=dur_ms,
                        status="ok" if batch_hits > 0 else "empty",
                        output_lines=batch_hits,
                        note=f"{batch_hits} CVE match(es)",
                        phase="packages",
                    )
    except Exception as exc:
        if executor is not None:
            executor.record_external_event(
                kind="api",
                command=f"POST https://api.osv.dev/v1/querybatch ({ecosystem}, {len(selected)} pkgs)",
                duration_ms=0,
                status="error",
                note=str(exc)[:140],
                phase="packages",
            )
        return vulns, f"Consultation OSV.dev indisponible (mode hors-ligne ou erreur réseau) : {exc}"

    return vulns, None


_CRITICAL_INTEGRITY_PREFIXES = (
    "/bin/",
    "/sbin/",
    "/usr/bin/",
    "/usr/sbin/",
    "/usr/libexec/",
    "/lib/",
    "/lib64/",
    "/usr/lib/",
    "/usr/lib64/",
    "/boot/",
)


def parse_package_integrity_output(output: str, package_manager: str) -> tuple[list[str], list[str]]:
    """Parse `dpkg --verify` or `rpm -Va` output into (modified_binaries_libs, modified_other).

    Configuration files marked `c` are ignored because normal admin customization is expected.
    Only files with an actual checksum/digest mismatch (`5` flag) are reported.
    """
    mod_critical: list[str] = []
    mod_other: list[str] = []
    _ = package_manager

    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        flags = parts[0]
        # Both dpkg --verify (`??5??????`) and rpm -Va (`S.5....T.`) place digest mismatch at index 2 ('5')
        if len(flags) < 3 or flags[2] != "5":
            continue
        # Skip configuration files (`c` marker between flags and path)
        if len(parts) >= 3 and parts[1] == "c":
            continue
        path = parts[-1]
        if not path.startswith("/"):
            continue
        entry = f"{flags}  {path}"
        if path.startswith(_CRITICAL_INTEGRITY_PREFIXES):
            mod_critical.append(entry)
        else:
            mod_other.append(entry)

    return mod_critical, mod_other


_VALID_PKG_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9+._:-]*$")


def _check_package_integrity(
    executor: CommandExecutor,
    os_info: OSInfo,
    *,
    installed_packages: dict[str, str] | None = None,
) -> list[Finding]:
    """Deep-scan check: verify critical system binaries/libraries against distro package hashes.

    On APT systems with 2,000+ installed packages, running unbounded `dpkg --verify` hashes
    every font/doc/locale file and frequently exceeds 120s. Targeting all `required`/`important`
    system packages plus installed security-critical packages completes in a few seconds while
    covering core binaries, libraries, auth/PAM, sudo, SSH, TLS, firewall, and server daemons.
    """
    if os_info.package_manager == "apt":
        prio_res = executor.run(
            "dpkg-query -W -f='${Priority} ${binary:Package}\\n' 2>/dev/null "
            "| awk '$1==\"required\" || $1==\"important\" {print $2}' || true",
            timeout=15,
        )
        target_pkgs: set[str] = set()
        for raw in prio_res.stdout.splitlines():
            pkg = raw.strip()
            if pkg and _VALID_PKG_NAME_RE.fullmatch(pkg):
                target_pkgs.add(pkg)
        if installed_packages:
            for pkg in installed_packages:
                if pkg in PRIORITY_PACKAGES and _VALID_PKG_NAME_RE.fullmatch(pkg):
                    target_pkgs.add(pkg)

        if target_pkgs:
            pkg_args = " ".join(shlex.quote(p) for p in sorted(target_pkgs))
            res = executor.run(f"dpkg --verify {pkg_args} 2>/dev/null | head -n 200 || true", timeout=90)
        else:
            res = executor.run("dpkg --verify 2>/dev/null | head -n 200 || true", timeout=90)
    elif os_info.package_manager == "dnf":
        res = executor.run("rpm -Va --nomtime --nocaps 2>/dev/null | head -n 200 || true", timeout=120)
    else:
        return []

    if not res.stdout.strip():
        return []

    mod_critical, mod_other = parse_package_integrity_output(res.stdout, os_info.package_manager)
    if not mod_critical and not mod_other:
        return []

    all_hits = mod_critical + mod_other
    sev = Severity.HIGH if mod_critical else Severity.MEDIUM
    verify_cmd = "dpkg --verify" if os_info.package_manager == "apt" else "rpm -Va"
    return [
        Finding(
            id="deep-pkg-integrity-modified",
            category="packages",
            severity=sev,
            title=f"Intégrité paquets : {len(all_hits)} fichier(s) système modifié(s) par rapport au paquet officiel",
            summary=(
                f"{len(mod_critical)} binaire(s)/bibliothèque(s) critique(s) et {len(mod_other)} autre(s) "
                f"fichier(s) non-config présentent une empreinte différente du paquet ({verify_cmd})."
            ),
            evidence="\n".join(all_hits[:25]),
            explanation=(
                "Un binaire ou une bibliothèque système dont l'empreinte diffère du paquet d'origine peut indiquer "
                "une altération manuelle, une mise à jour interrompue ou une compromission (trojanisation)."
            ),
            recommendation=(
                f"Identifiez le paquet propriétaire (`{'dpkg -S <fichier>' if os_info.package_manager == 'apt' else 'rpm -qf <fichier>'}`) "
                "et réinstallez le paquet officiel si la modification n'est pas expliquée."
            ),
        )
    ]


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
    deep_scan: bool = False,
    stats_out: dict[str, int] | None = None,
) -> tuple[list[Finding], list[PackageVulnerability], list[str]]:
    """Collect outdated packages, security updates, optional OSV CVE matches, and deep integrity checks."""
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

    if stats_out is not None:
        stats_out["packages_total"] = len(installed)
        stats_out["packages_osv_checked"] = 0

    if deep_scan:
        findings.extend(
            _check_package_integrity(executor, os_info, installed_packages=installed)
        )

    if include_cve_lookup and installed:
        vulns, osv_note = query_osv_vulnerabilities(
            installed,
            os_info.family,
            deep_scan=deep_scan,
            executor=executor,
            stats_out=stats_out,
        )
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
