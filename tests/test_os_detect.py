"""Tests for Ubuntu, Debian, and Fedora OS detection."""

from sentinux.collectors.os_detect import detect_os
from sentinux.executors.base import CommandResult
from sentinux.models import DistroFamily
from tests.conftest import FakeExecutor


def test_detect_ubuntu():
    ex = FakeExecutor(
        files={
            "/etc/os-release": 'ID=ubuntu\nID_LIKE=debian\nPRETTY_NAME="Ubuntu 24.04.1 LTS"\nVERSION_ID="24.04"\n',
            "/sys/kernel/security/apparmor": "",
        },
        commands={
            "uname -r": CommandResult("uname", 0, "6.8.0-49-generic\nx86_64\nmy-ubuntu\n1000\n", ""),
            "for cmd in apt-get": CommandResult("tools", 0, "apt-get\nufw\naa-status\nsudo\n", ""),
        },
    )
    info = detect_os(ex)
    assert info.family == DistroFamily.UBUNTU
    assert info.package_manager == "apt"
    assert info.firewall_tool == "ufw"
    assert info.mac_system == "apparmor"
    assert info.hostname == "my-ubuntu"
    assert info.is_root is False


def test_detect_debian():
    ex = FakeExecutor(
        files={
            "/etc/os-release": 'ID=debian\nPRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\nVERSION_ID="12"\n',
        },
        commands={
            "uname -r": CommandResult("uname", 0, "6.1.0-25-amd64\nx86_64\ndeb-srv\n0\n", ""),
            "for cmd in apt-get": CommandResult("tools", 0, "apt-get\nnft\nsudo\n", ""),
        },
    )
    info = detect_os(ex)
    assert info.family == DistroFamily.DEBIAN
    assert info.package_manager == "apt"
    assert info.firewall_tool == "nftables"
    assert info.is_root is True


def test_detect_fedora():
    ex = FakeExecutor(
        files={
            "/etc/os-release": 'ID=fedora\nPRETTY_NAME="Fedora Linux 41 (Workstation Edition)"\nVERSION_ID=41\n',
            "/sys/fs/selinux": "",
        },
        commands={
            "uname -r": CommandResult("uname", 0, "6.11.4-301.fc41.x86_64\nx86_64\nfed-pc\n1000\n", ""),
            "for cmd in apt-get": CommandResult("tools", 0, "dnf\nfirewall-cmd\ngetenforce\nsudo\n", ""),
        },
    )
    info = detect_os(ex)
    assert info.family == DistroFamily.FEDORA
    assert info.package_manager == "dnf"
    assert info.firewall_tool == "firewalld"
    assert info.mac_system == "selinux"


def test_detect_prefers_active_nftables_service_without_root():
    ex = FakeExecutor(
        files={
            "/etc/os-release": 'ID=debian\nPRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\nVERSION_ID="12"\n',
        },
        commands={
            "uname -r": CommandResult("uname", 0, "6.1.0-25-amd64\nx86_64\ndeb-pc\n1000\n", ""),
            "for cmd in apt-get": CommandResult("tools", 0, "apt-get\nufw\nnft\nsudo\n", ""),
            "for svc in ufw": CommandResult("fw-svc", 0, "nftables\n", ""),
        },
    )
    info = detect_os(ex)
    assert info.firewall_tool == "nftables"
    assert info.is_root is False


def test_detect_active_iptables_and_ferm_services():
    ex = FakeExecutor(
        files={
            "/etc/os-release": 'ID=fedora\nPRETTY_NAME="Fedora Linux 41"\nVERSION_ID="41"\n',
        },
        commands={
            "uname -r": CommandResult("uname", 0, "6.11.4-fc41\nx86_64\nfed-srv\n1000\n", ""),
            "for cmd in apt-get": CommandResult("tools", 0, "dnf\niptables\nsudo\n", ""),
            "for svc in ufw": CommandResult("fw-svc", 0, "iptables\n", ""),
        },
    )
    info = detect_os(ex)
    assert info.firewall_tool == "iptables"


def test_detect_raspberry_pi_os_trixie_64bit_and_32bit_codename_fallback():
    from sentinux.collectors.packages import resolve_osv_ecosystem

    # Raspberry Pi OS 64-bit Trixie (even if VERSION_ID is omitted on early/testing images)
    ex64 = FakeExecutor(
        files={
            "/etc/os-release": (
                'PRETTY_NAME="Debian GNU/Linux 13 (trixie)"\n'
                'ID=debian\n'
                'VERSION_CODENAME=trixie\n'
            ),
        },
        commands={
            "uname -r": CommandResult("uname", 0, "6.12.20+rpt-rpi-2712\naarch64\nrpi5\n1000\n", ""),
            "for cmd in apt-get": CommandResult("tools", 0, "apt-get\nnft\nsudo\n", ""),
        },
    )
    info64 = detect_os(ex64)
    assert info64.family == DistroFamily.DEBIAN
    assert info64.version == "13"
    assert info64.arch == "aarch64"
    assert resolve_osv_ecosystem(info64.family, info64) == "Debian:13"

    # Raspberry Pi OS 32-bit Trixie (ID=raspbian, armv7l)
    ex32 = FakeExecutor(
        files={
            "/etc/os-release": (
                'PRETTY_NAME="Raspbian GNU/Linux 13 (trixie)"\n'
                'ID=raspbian\n'
                'ID_LIKE=debian\n'
                'VERSION_ID="13"\n'
                'VERSION_CODENAME=trixie\n'
            ),
        },
        commands={
            "uname -r": CommandResult("uname", 0, "6.12.20+rpt-rpi-v7l\narmv7l\nrpi4\n1000\n", ""),
            "for cmd in apt-get": CommandResult("tools", 0, "apt-get\nufw\nsudo\n", ""),
        },
    )
    info32 = detect_os(ex32)
    assert info32.family == DistroFamily.DEBIAN
    assert info32.version == "13"
    assert info32.arch == "armv7l"
    assert resolve_osv_ecosystem(info32.family, info32) == "Debian:13"
