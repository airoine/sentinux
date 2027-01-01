"""Linux distribution and system environment detector (Ubuntu, Debian, Fedora)."""

from __future__ import annotations

from sentinux.executors.base import CommandExecutor
from sentinux.models import DistroFamily, OSInfo

UBUNTU_IDS = {"ubuntu", "pop", "linuxmint", "elementary", "zorin", "neon"}
DEBIAN_IDS = {"debian", "kali", "raspbian", "devuan", "mx", "pureos"}
FEDORA_IDS = {"fedora", "rhel", "centos", "rocky", "almalinux", "nobara"}

DEBIAN_CODENAME_VERSIONS: dict[str, str] = {
    "bullseye": "11",
    "bookworm": "12",
    "trixie": "13",
    "forky": "14",
}


def parse_os_release(content: str) -> dict[str, str]:
    """Parse /etc/os-release key=value lines into a dictionary."""
    data: dict[str, str] = {}
    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        data[key.strip()] = value.strip().strip('"').strip("'")
    return data


def classify_distro_family(distro_id: str, id_like: str = "") -> DistroFamily:
    """Classify a Linux distro into UBUNTU, DEBIAN, FEDORA, or UNKNOWN."""
    did = distro_id.lower().strip()
    like_tokens = {tok.lower().strip() for tok in id_like.split() if tok.strip()}

    if did in UBUNTU_IDS:
        return DistroFamily.UBUNTU
    if did in DEBIAN_IDS:
        return DistroFamily.DEBIAN
    if did in FEDORA_IDS:
        return DistroFamily.FEDORA

    if "ubuntu" in like_tokens:
        return DistroFamily.UBUNTU
    if "debian" in like_tokens:
        return DistroFamily.DEBIAN
    if "fedora" in like_tokens or "rhel" in like_tokens:
        return DistroFamily.FEDORA

    return DistroFamily.UNKNOWN


def detect_os(executor: CommandExecutor) -> OSInfo:
    """Detect OS distribution, package manager, firewall, MAC, and privilege level."""
    os_release_text = executor.read_file("/etc/os-release") or ""
    parsed = parse_os_release(os_release_text)

    distro_id = parsed.get("ID", "unknown").lower()
    id_like = parsed.get("ID_LIKE", "")
    distro_name = parsed.get("PRETTY_NAME") or parsed.get("NAME") or "Unknown Linux"
    version = parsed.get("VERSION_ID", "")
    if not version:
        codename = parsed.get("VERSION_CODENAME", "").lower().strip()
        if codename in DEBIAN_CODENAME_VERSIONS:
            version = DEBIAN_CODENAME_VERSIONS[codename]
    family = classify_distro_family(distro_id, id_like)

    uname_res = executor.run("uname -r; uname -m; hostname; id -u")
    lines = [ln.strip() for ln in uname_res.stdout.splitlines()] if uname_res.ok else []
    kernel = lines[0] if len(lines) > 0 else ""
    arch = lines[1] if len(lines) > 1 else ""
    hostname = lines[2] if len(lines) > 2 else ""
    is_root = (lines[3] == "0") if len(lines) > 3 else False

    tools_res = executor.run(
        "PATH=\"$PATH:/usr/local/sbin:/usr/sbin:/sbin\"; "
        "for cmd in apt-get dnf ufw firewall-cmd nft iptables aa-status getenforce sudo; do "
        "command -v $cmd >/dev/null 2>&1 && echo $cmd; done"
    )
    available = {ln.strip() for ln in tools_res.stdout.splitlines() if ln.strip()}

    fw_svc_res = executor.run(
        "for svc in ufw firewalld nftables iptables ip6tables netfilter-persistent ferm shorewall; do "
        "systemctl is-active --quiet $svc 2>/dev/null && echo $svc; done; true"
    )
    active_fw_svcs = {ln.strip() for ln in fw_svc_res.stdout.splitlines() if ln.strip()}

    if "apt-get" in available:
        pkg_mgr = "apt"
    elif "dnf" in available:
        pkg_mgr = "dnf"
    else:
        pkg_mgr = "unknown"

    if "ufw" in active_fw_svcs:
        fw_tool = "ufw"
    elif "firewalld" in active_fw_svcs:
        fw_tool = "firewalld"
    elif "nftables" in active_fw_svcs:
        fw_tool = "nftables"
    elif active_fw_svcs & {"iptables", "ip6tables", "ferm", "shorewall"}:
        fw_tool = "iptables"
    elif "netfilter-persistent" in active_fw_svcs:
        fw_tool = "iptables" if executor.file_exists("/etc/iptables/rules.v4") else (
            "nftables" if "nft" in available else "iptables"
        )
    elif "ufw" in available:
        fw_tool = "ufw"
    elif "firewall-cmd" in available:
        fw_tool = "firewalld"
    elif "nft" in available:
        fw_tool = "nftables"
    elif "iptables" in available:
        fw_tool = "iptables"
    else:
        fw_tool = "none"

    if "aa-status" in available or executor.file_exists("/sys/kernel/security/apparmor"):
        mac = "apparmor"
    elif "getenforce" in available or executor.file_exists("/sys/fs/selinux"):
        mac = "selinux"
    else:
        mac = "none"

    has_sudo = is_root or ("sudo" in available)

    return OSInfo(
        distro_id=distro_id,
        distro_name=distro_name,
        version=version,
        family=family,
        kernel=kernel,
        arch=arch,
        hostname=hostname,
        package_manager=pkg_mgr,
        firewall_tool=fw_tool,
        mac_system=mac,
        is_root=is_root,
        has_sudo=has_sudo,
    )
