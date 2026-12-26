"""Container (Docker / Podman) and desktop sandbox (Flatpak / Snap) security collector.

Works uniformly across Ubuntu, Debian, and Fedora (local workstations and SSH servers).
"""

from __future__ import annotations

import json
import shlex
from typing import Any

from sentinux.executors.base import CommandExecutor
from sentinux.models import Finding, OSInfo, RemediationAction, RiskLevel, Severity

DANGEROUS_CAPS = {
    "ALL",
    "SYS_ADMIN",
    "CAP_SYS_ADMIN",
    "NET_ADMIN",
    "CAP_NET_ADMIN",
    "SYS_PTRACE",
    "CAP_SYS_PTRACE",
    "SYS_MODULE",
    "CAP_SYS_MODULE",
    "DAC_READ_SEARCH",
    "CAP_DAC_READ_SEARCH",
}

SENSITIVE_SOCKETS = (
    "/var/run/docker.sock",
    "/run/docker.sock",
    "/run/podman/podman.sock",
    "/var/run/crio/crio.sock",
)


def parse_container_inspect_json(
    raw_json: str,
    *,
    engine: str = "docker",
    firewall_active: bool = False,
    firewall_tool: str = "ufw",
) -> list[Finding]:
    """Analyze JSON output from `docker inspect` or `podman inspect` into security findings."""
    findings: list[Finding] = []
    try:
        containers = json.loads(raw_json)
    except json.JSONDecodeError:
        return findings
    if not isinstance(containers, list):
        return findings

    privileged_names: list[str] = []
    socket_mounts: list[str] = []
    dangerous_caps_hits: list[str] = []
    host_ns_hits: list[str] = []
    root_containers: list[str] = []
    ufw_bypass_bindings: list[str] = []

    for c in containers:
        if not isinstance(c, dict):
            continue
        name = str(c.get("Name", "")).lstrip("/") or str(c.get("Id", ""))[:12] or "container"
        host_cfg: dict[str, Any] = c.get("HostConfig") or {}
        cfg: dict[str, Any] = c.get("Config") or {}
        net_settings: dict[str, Any] = c.get("NetworkSettings") or {}

        # 1. Privileged mode
        if host_cfg.get("Privileged") is True:
            privileged_names.append(name)

        # 2. Mounted container daemon sockets (full host root escape)
        mounts = c.get("Mounts") or []
        binds = host_cfg.get("Binds") or []
        mount_sources: list[str] = []
        for m in mounts:
            if isinstance(m, dict) and m.get("Source"):
                mount_sources.append(str(m["Source"]))
        for b in binds:
            if isinstance(b, str) and ":" in b:
                mount_sources.append(b.split(":", 1)[0])
        for src in mount_sources:
            if any(sock in src for sock in SENSITIVE_SOCKETS):
                socket_mounts.append(f"{name} ({src})")
                break

        # 3. Dangerous Linux capabilities
        caps_add = host_cfg.get("CapAdd") or []
        bad_caps = [str(cap) for cap in caps_add if str(cap).upper() in DANGEROUS_CAPS]
        if bad_caps:
            dangerous_caps_hits.append(f"{name} ({', '.join(bad_caps)})")

        # 4. Shared host namespaces (network / pid / ipc)
        ns_flags = []
        if str(host_cfg.get("NetworkMode", "")).lower() == "host":
            ns_flags.append("net=host")
        if str(host_cfg.get("PidMode", "")).lower() == "host":
            ns_flags.append("pid=host")
        if str(host_cfg.get("IpcMode", "")).lower() == "host":
            ns_flags.append("ipc=host")
        if ns_flags:
            host_ns_hits.append(f"{name} ({', '.join(ns_flags)})")

        # 5. Container running as root (UID 0)
        user_val = str(cfg.get("User", "")).strip()
        if user_val in ("", "0", "root", "0:0", "root:root"):
            root_containers.append(name)

        # 6. Docker public port bindings bypassing UFW / host firewall!
        if engine == "docker":
            ports_map = net_settings.get("Ports") or host_cfg.get("PortBindings") or {}
            if isinstance(ports_map, dict):
                for cport, bindings in ports_map.items():
                    if not isinstance(bindings, list):
                        continue
                    for b in bindings:
                        if not isinstance(b, dict):
                            continue
                        host_ip = str(b.get("HostIp", "")).strip()
                        host_port = str(b.get("HostPort", "")).strip()
                        if host_port and host_ip in ("", "0.0.0.0", "::"):
                            ufw_bypass_bindings.append(f"{name}: {host_ip or '0.0.0.0'}:{host_port} -> {cport}")

    if privileged_names:
        findings.append(
            Finding(
                id=f"{engine}-privileged-containers",
                category="containers",
                severity=Severity.CRITICAL,
                title=f"Conteneur(s) {engine.upper()} en mode --privileged ({len(privileged_names)})",
                summary=f"Conteneurs privilégiés : {', '.join(privileged_names[:6])}.",
                evidence=", ".join(privileged_names),
                explanation=(
                    "Un conteneur --privileged dispose d'un accès quasi-complet au noyau et aux périphériques "
                    "de l'hôte : toute compromission du conteneur permet une évasion immédiate vers root."
                ),
                recommendation=(
                    "Supprimez `--privileged` de vos docker-compose / commandes de lancement et n'accordez "
                    "que les capabilities strictement nécessaires (`--cap-drop=ALL --cap-add=...`)."
                ),
            )
        )

    if socket_mounts:
        findings.append(
            Finding(
                id=f"{engine}-socket-mounted",
                category="containers",
                severity=Severity.CRITICAL,
                title=f"Socket {engine} monté dans un conteneur ({len(socket_mounts)})",
                summary=f"Accès direct au démon {engine} depuis : {', '.join(socket_mounts[:5])}.",
                evidence="\n".join(socket_mounts),
                explanation=(
                    "Monter `/var/run/docker.sock` ou `podman.sock` dans un conteneur équivaut à lui donner "
                    "un accès root sans mot de passe sur toute la machine hôte."
                ),
                recommendation=(
                    "Retirez le montage du socket ou placez un proxy en lecture seule (ex. docker-socket-proxy) "
                    "limitant strictement les endpoints autorisés."
                ),
            )
        )

    if ufw_bypass_bindings:
        fw_note = (
            f"Bien que `{firewall_tool}` soit actif, Docker insère des règles NAT/FORWARD directement dans iptables/nftables "
            "qui court-circuitent les règles d'entrée UFW."
            if firewall_active
            else "Les ports publiés sur 0.0.0.0 exposent directement les services conteneurisés sur toutes les interfaces réseau."
        )
        findings.append(
            Finding(
                id="docker-ufw-firewall-bypass",
                category="containers",
                severity=Severity.HIGH,
                title=f"Ports Docker exposés sur 0.0.0.0 (contournement pare-feu/UFW) ({len(ufw_bypass_bindings)})",
                summary=f"Expositions détectées : {', '.join(ufw_bypass_bindings[:4])}.",
                evidence="\n".join(ufw_bypass_bindings[:20]),
                explanation=(
                    f"{fw_note} Une base de données ou interface d'administration publiée avec `-p 5432:5432` "
                    "peut ainsi être joignable depuis le réseau externe à votre insu."
                ),
                recommendation=(
                    "Liez les ports internes sur localhost (`-p 127.0.0.1:PORT:PORT`) dans vos fichiers Compose "
                    "ou filtrez le trafic entrant dans la chaîne iptables `DOCKER-USER`."
                ),
                remediation=RemediationAction(
                    id="fix-docker-user-chain",
                    title="Inspecter la chaîne DOCKER-USER et vérifier les liaisons 0.0.0.0",
                    description="Affiche les règles DOCKER-USER actuelles et les conteneurs liés sur 0.0.0.0 pour correction ciblée.",
                    commands=[
                        "iptables -L DOCKER-USER -n -v || true",
                        "docker ps --format 'table {{.Names}}\\t{{.Ports}}'",
                    ],
                    risk_level=RiskLevel.LOW,
                    requires_root=True,
                    crash_warning="Commandes de diagnostic non destructrices ; adaptez ensuite vos ports vers 127.0.0.1 dans compose.yml.",
                ),
            )
        )

    if dangerous_caps_hits:
        findings.append(
            Finding(
                id=f"{engine}-dangerous-capabilities",
                category="containers",
                severity=Severity.HIGH,
                title=f"Conteneur(s) {engine} avec capabilities noyau dangereuses ({len(dangerous_caps_hits)})",
                summary=", ".join(dangerous_caps_hits[:5]),
                evidence="\n".join(dangerous_caps_hits),
                explanation=(
                    "Des capabilities comme SYS_ADMIN, SYS_PTRACE ou SYS_MODULE permettent souvent de sortir "
                    "de l'isolation du conteneur ou d'injecter du code dans les processus de l'hôte."
                ),
                recommendation="Utilisez `--cap-drop=ALL` puis ajoutez uniquement les capabilities minimales requises.",
            )
        )

    if host_ns_hits:
        findings.append(
            Finding(
                id=f"{engine}-host-namespace",
                category="containers",
                severity=Severity.HIGH,
                title=f"Conteneur(s) {engine} partageant l'espace de noms hôte ({len(host_ns_hits)})",
                summary=", ".join(host_ns_hits[:5]),
                evidence="\n".join(host_ns_hits),
                explanation=(
                    "Partager le réseau (`--net=host`) ou les processus (`--pid=host`) de la machine supprime "
                    "une couche clé d'isolation entre le conteneur et le système hôte."
                ),
                recommendation="Utilisez un réseau bridge dédié et évitez `--pid=host` / `--ipc=host`.",
            )
        )

    if root_containers:
        findings.append(
            Finding(
                id=f"{engine}-running-as-root",
                category="containers",
                severity=Severity.MEDIUM,
                title=f"Conteneur(s) {engine} exécuté(s) en root (UID 0) ({len(root_containers)})",
                summary=f"Conteneurs sans utilisateur dédié : {', '.join(root_containers[:6])}.",
                evidence=", ".join(root_containers),
                explanation=(
                    "Exécuter un processus conteneurisé en UID 0 accroît fortement l'impact d'une faille "
                    "d'application ou d'une mauvaise configuration de volume."
                ),
                recommendation="Définissez `USER nonroot` dans le Dockerfile ou `user: \"1000:1000\"` dans compose.yml (ou utilisez Podman rootless).",
            )
        )

    return findings


def _check_docker_group(executor: CommandExecutor) -> list[Finding]:
    grp = executor.read_file("/etc/group") or ""
    for line in grp.splitlines():
        if line.startswith("docker:"):
            parts = line.split(":")
            if len(parts) >= 4 and parts[3].strip():
                members = [m.strip() for m in parts[3].split(",") if m.strip()]
                if members:
                    return [
                        Finding(
                            id="docker-group-members",
                            category="containers",
                            severity=Severity.MEDIUM,
                            title=f"Utilisateur(s) dans le groupe `docker` ({len(members)})",
                            summary=f"Membres : {', '.join(members)} (accès équivalent à root sans mot de passe).",
                            evidence=line,
                            explanation=(
                                "Tout membre du groupe `docker` peut monter `/` dans un conteneur et obtenir "
                                "instantanément les droits root sur la machine sans authentification sudo."
                            ),
                            recommendation=(
                                "Préférez Docker en mode Rootless ou Podman rootless, et limitez le groupe `docker` "
                                "aux seuls comptes administrateurs de confiance."
                            ),
                        )
                    ]
    return []


def _check_flatpak_sandboxes(executor: CommandExecutor) -> list[Finding]:
    findings: list[Finding] = []
    if not executor.command_exists("flatpak"):
        return findings

    res = executor.run("LC_ALL=C flatpak list --app --columns=application 2>/dev/null", timeout=15)
    if not res.ok or not res.stdout.strip():
        return findings

    apps = [line.strip() for line in res.stdout.splitlines() if line.strip() and "." in line][:40]
    host_fs_apps: list[str] = []
    broad_perm_apps: list[str] = []

    for app_id in apps:
        info = executor.run(f"LC_ALL=C flatpak info --show-permissions {shlex.quote(app_id)} 2>/dev/null", timeout=8)
        if not info.ok or not info.stdout:
            continue
        perms = info.stdout
        has_host = any(
            tok in perms for tok in ("filesystems=host;", "filesystems=host\n", ";host;", ";host\n", "host:rw")
        )
        if has_host:
            host_fs_apps.append(app_id)
        elif "system-bus" in perms or "devices=all" in perms:
            broad_perm_apps.append(app_id)

    if host_fs_apps:
        cmds = [f"flatpak override --user --nofilesystem=host {shlex.quote(a)}" for a in host_fs_apps[:10]]
        findings.append(
            Finding(
                id="flatpak-host-filesystem",
                category="sandbox",
                severity=Severity.HIGH,
                title=f"Application(s) Flatpak avec accès complet au disque hôte ({len(host_fs_apps)})",
                summary=f"Accès `filesystem=host` : {', '.join(host_fs_apps[:5])}.",
                evidence="\n".join(host_fs_apps),
                explanation=(
                    "L'autorisation `--filesystem=host` neutralise en grande partie l'isolation Flatpak et "
                    "permet à l'application de lire vos fichiers personnels et clés locales."
                ),
                recommendation=(
                    "Restreignez ces permissions via Flatseal ou `flatpak override --user --nofilesystem=host <app>`."
                ),
                remediation=RemediationAction(
                    id="fix-flatpak-host-fs",
                    title="Retirer l'accès filesystem=host aux applications Flatpak concernées",
                    description="Applique `flatpak override --user --nofilesystem=host` sur les applications détectées.",
                    commands=cmds,
                    risk_level=RiskLevel.LOW,
                    requires_root=False,
                    crash_warning="Certaines applications (IDE, éditeurs) peuvent nécessiter ensuite un accès ciblé à un dossier précis.",
                    rollback_hint="Annulez avec `flatpak override --user --reset <app>`.",
                ),
            )
        )

    if broad_perm_apps:
        findings.append(
            Finding(
                id="flatpak-broad-permissions",
                category="sandbox",
                severity=Severity.LOW,
                title=f"Application(s) Flatpak avec permissions étendues ({len(broad_perm_apps)})",
                summary=f"Accès `devices=all` ou `system-bus` : {', '.join(broad_perm_apps[:6])}.",
                evidence="\n".join(broad_perm_apps),
                explanation=(
                    "L'accès à tous les périphériques (`devices=all`) ou au bus D-Bus système élargit la "
                    "surface d'attaque d'une application bureau compromise."
                ),
                recommendation="Passez en revue ces autorisations avec Flatseal ou `flatpak info --show-permissions`.",
            )
        )
    return findings


def _check_snap_classic(executor: CommandExecutor) -> list[Finding]:
    if not executor.command_exists("snap"):
        return []
    res = executor.run("LC_ALL=C snap list 2>/dev/null", timeout=10)
    if not res.ok or not res.stdout.strip():
        return []
    classic_snaps: list[str] = []
    for line in res.stdout.splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 6 and "classic" in parts[-1].lower():
            classic_snaps.append(parts[0])
    if not classic_snaps:
        return []
    return [
        Finding(
            id="snap-classic-confinement",
            category="sandbox",
            severity=Severity.LOW,
            title=f"Paquet(s) Snap sans confinement (`classic`) ({len(classic_snaps)})",
            summary=f"Snaps en mode classic (accès complet hors sandbox) : {', '.join(classic_snaps[:8])}.",
            evidence=", ".join(classic_snaps),
            explanation=(
                "Les paquets Snap installés avec `--classic` ne sont pas confinés par AppArmor et disposent "
                "des mêmes privilèges fichiers/système que l'utilisateur courant."
            ),
            recommendation="Vérifiez que chaque snap `classic` provient d'un éditeur de confiance et supprimez ceux qui sont inutilisés.",
        )
    ]


def collect_container_and_sandbox_findings(executor: CommandExecutor, os_info: OSInfo) -> list[Finding]:
    """Audit Docker, Podman, Flatpak, and Snap security posture on Ubuntu, Debian, and Fedora."""
    findings: list[Finding] = []
    fw_active = os_info.firewall_tool not in ("none", "unknown", "")

    for engine in ("docker", "podman"):
        if not executor.command_exists(engine):
            continue
        ps_res = executor.run(f"{engine} ps -q 2>/dev/null", timeout=10)
        if not ps_res.ok and engine == "docker":
            ps_res = executor.run("docker ps -q 2>/dev/null", timeout=10, use_sudo=True)
        ids = [cid.strip() for cid in ps_res.stdout.splitlines() if cid.strip()]
        if ids:
            quoted_ids = " ".join(shlex.quote(cid) for cid in ids[:50])
            insp = executor.run(f"{engine} inspect {quoted_ids} 2>/dev/null", timeout=15)
            if not insp.ok and engine == "docker":
                insp = executor.run(f"docker inspect {quoted_ids} 2>/dev/null", timeout=15, use_sudo=True)
            if insp.ok and insp.stdout.strip():
                findings.extend(
                    parse_container_inspect_json(
                        insp.stdout,
                        engine=engine,
                        firewall_active=fw_active,
                        firewall_tool=os_info.firewall_tool,
                    )
                )

    findings.extend(_check_docker_group(executor))
    findings.extend(_check_flatpak_sandboxes(executor))
    findings.extend(_check_snap_classic(executor))
    return findings
