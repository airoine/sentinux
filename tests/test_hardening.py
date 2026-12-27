"""Tests for multi-distro hardening checks (SSH, firewall, MAC, sysctl, users, services)."""

from sentinux.collectors.hardening import run_hardening_collectors
from sentinux.executors.base import CommandResult
from sentinux.models import DistroFamily, OSInfo, Severity
from tests.conftest import FakeExecutor


def test_ubuntu_hardening_detects_weak_ssh_firewall_and_uid0():
    os_info = OSInfo(
        distro_id="ubuntu",
        distro_name="Ubuntu 24.04 LTS",
        family=DistroFamily.UBUNTU,
        package_manager="apt",
        firewall_tool="ufw",
        mac_system="apparmor",
    )
    ex = FakeExecutor(
        files={
            "/etc/ssh/sshd_config": (
                "PermitRootLogin yes\n"
                "PasswordAuthentication yes\n"
                "PermitEmptyPasswords yes\n"
                "X11Forwarding yes\n"
                "MaxAuthTries 6\n"
            ),
            "/etc/passwd": "root:x:0:0:root:/root:/bin/bash\nbackdoor:x:0:0::/tmp:/bin/sh\n",
            "/sys/module/apparmor/parameters/enabled": "N\n",
        },
        commands={
            "systemctl is-active ssh": CommandResult("ssh", 0, "active\n", ""),
            "sshd -T": CommandResult("sshd", 1, "", "permission denied"),
            "ufw status": CommandResult("ufw", 0, "Status: inactive\n", ""),
            "dpkg -s unattended-upgrades": CommandResult("dpkg", 0, "no\n", ""),
            "sysctl -n kernel.randomize_va_space": CommandResult("sysctl", 0, "0\n", ""),
            "sysctl -n kernel.kptr_restrict": CommandResult("sysctl", 0, "0\n", ""),
            "systemctl list-units": CommandResult("systemctl", 0, "telnet.socket loaded active listening\n", ""),
        },
    )
    findings = run_hardening_collectors(ex, os_info)
    ids = {f.id for f in findings}

    assert "ssh-permit-root-login" in ids
    assert "ssh-empty-passwords" in ids
    assert "ssh-password-auth" in ids
    assert "firewall-inactive" in ids
    assert "mac-apparmor-disabled" in ids
    assert "updates-unattended-disabled" in ids
    assert "kernel-sysctl-hardening" in ids
    assert "users-extra-uid0" in ids
    assert "service-telnet-socket" in ids

    root_finding = next(f for f in findings if f.id == "ssh-permit-root-login")
    assert root_finding.severity == Severity.CRITICAL
    assert root_finding.remediation is not None
    assert root_finding.remediation.dead_man_switch is True


def test_fedora_hardening_detects_selinux_and_firewalld():
    os_info = OSInfo(
        distro_id="fedora",
        distro_name="Fedora 41",
        family=DistroFamily.FEDORA,
        package_manager="dnf",
        firewall_tool="firewalld",
        mac_system="selinux",
    )
    ex = FakeExecutor(
        files={"/etc/passwd": "root:x:0:0:root:/root:/bin/bash\n"},
        commands={
            "firewall-cmd --state": CommandResult("fw", 1, "not running\n", ""),
            "getenforce": CommandResult("se", 0, "Permissive\n", ""),
            "dnf-automatic.timer": CommandResult("dnf", 0, "disabled\n", ""),
        },
    )
    findings = run_hardening_collectors(ex, os_info)
    ids = {f.id for f in findings}
    assert "firewall-inactive" in ids
    assert "mac-selinux-not-enforcing" in ids
    assert "updates-dnf-automatic-disabled" in ids
    fw = next(f for f in findings if f.id == "firewall-inactive")
    assert fw.remediation is not None
    assert any("firewalld" in cmd for cmd in fw.remediation.commands)


def test_nftables_active_systemd_and_unverified_without_sudo():
    from sentinux.collectors.hardening import check_firewall
    from sentinux.executors.local import LocalExecutor

    os_info = OSInfo(
        distro_id="debian",
        distro_name="Debian 12",
        family=DistroFamily.DEBIAN,
        package_manager="apt",
        firewall_tool="nftables",
        is_root=False,
    )

    # Case 1: nftables.service active -> detected as active even without root/sudo
    ex_active = FakeExecutor(
        commands={
            "systemctl is-active nftables": CommandResult("systemctl", 0, "active\n", ""),
        }
    )
    assert check_firewall(ex_active, os_info) == []

    # Case 2: nftables rules loaded manually (service inactive), non-root denied -> INFO finding, NOT HIGH false alarm
    ex_denied = FakeExecutor(
        commands={
            "systemctl is-active nftables": CommandResult("systemctl", 0, "inactive\n", ""),
            "nft list ruleset": CommandResult("nft", 1, "", "Operation not permitted"),
        }
    )
    findings = check_firewall(ex_denied, os_info)
    assert len(findings) == 1
    assert findings[0].id == "firewall-unverified-no-root"
    assert findings[0].severity == Severity.INFO

    # Case 3: LocalExecutor preserves /usr/sbin and /sbin in PATH
    with LocalExecutor() as local_ex:
        res = local_ex.run('echo "$PATH"')
    assert res.ok
    assert "/usr/sbin" in res.stdout and "/sbin" in res.stdout
