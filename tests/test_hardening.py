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
    sysctl_f = next(f for f in findings if f.id == "kernel-sysctl-hardening")
    assert "kernel.randomize_va_space=0" in sysctl_f.summary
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


def test_iptables_filtering_ipv6_gap_docker_trap_and_non_root():
    from sentinux.collectors.hardening import (
        check_firewall,
        parse_iptables_rules,
        parse_nft_ruleset_inbound,
    )

    ipt_os = OSInfo(
        distro_id="debian",
        distro_name="Debian 12",
        family=DistroFamily.DEBIAN,
        package_manager="apt",
        firewall_tool="iptables",
        is_root=True,
    )

    # 1. Both IPv4 and IPv6 filtered via iptables/ip6tables -> clean
    ipt_drop = "-P INPUT DROP\n-P FORWARD DROP\n-P OUTPUT ACCEPT\n-A INPUT -i lo -j ACCEPT\n"
    ex_both = FakeExecutor(
        files={"/proc/sys/net/ipv6/conf/all/disable_ipv6": "0\n"},
        commands={
            "iptables -S": CommandResult("iptables", 0, ipt_drop, ""),
            "ip6tables -S": CommandResult("ip6tables", 0, ipt_drop, ""),
        },
    )
    assert check_firewall(ex_both, ipt_os) == []

    # 2. IPv4 filtered via iptables, IPv6 left wide open -> MEDIUM firewall-ipv6-unfiltered
    ip6_open = "-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n"
    ex_v6_open = FakeExecutor(
        files={"/proc/sys/net/ipv6/conf/all/disable_ipv6": "0\n"},
        commands={
            "iptables -S": CommandResult("iptables", 0, ipt_drop, ""),
            "ip6tables -S": CommandResult("ip6tables", 0, ip6_open, ""),
        },
    )
    v6_findings = check_firewall(ex_v6_open, ipt_os)
    assert len(v6_findings) == 1
    assert v6_findings[0].id == "firewall-ipv6-unfiltered"
    assert v6_findings[0].severity == Severity.MEDIUM

    # 3. Docker-only chains with INPUT ACCEPT -> must NOT pass as active firewall!
    docker_only = "-P INPUT ACCEPT\n-P FORWARD DROP\n-P OUTPUT ACCEPT\n-N DOCKER\n-N DOCKER-USER\n-A FORWARD -j DOCKER-USER\n"
    assert parse_iptables_rules(docker_only)["input_filtered"] is False
    ex_docker_only = FakeExecutor(
        commands={"iptables -S": CommandResult("iptables", 0, docker_only, "")}
    )
    doc_findings = check_firewall(ex_docker_only, ipt_os)
    assert len(doc_findings) == 1
    assert doc_findings[0].id == "firewall-inactive"
    assert doc_findings[0].severity == Severity.HIGH
    assert "Docker" in doc_findings[0].summary

    # 4. Non-root iptables denied (no active systemd service) -> honest INFO, not false HIGH
    ipt_nonroot = OSInfo(
        distro_id="debian",
        distro_name="Debian 12",
        family=DistroFamily.DEBIAN,
        package_manager="apt",
        firewall_tool="iptables",
        is_root=False,
    )
    ex_denied = FakeExecutor(
        commands={
            "iptables -S": CommandResult("iptables", 4, "", "iptables v1.8.9: can't initialize iptables table `filter': Permission denied (you must be root)"),
        }
    )
    nr_findings = check_firewall(ex_denied, ipt_nonroot)
    assert len(nr_findings) == 1
    assert nr_findings[0].id == "firewall-unverified-no-root"
    assert nr_findings[0].severity == Severity.INFO

    # 5. Active systemd `iptables` / `shorewall` service detected without root
    ex_svc = FakeExecutor(
        commands={"for s in nftables": CommandResult("svc", 0, "iptables\n", "")}
    )
    assert check_firewall(ex_svc, ipt_nonroot) == []

    # 6. nftables parser distinguishes NAT-only table from real hook input drop table
    nft_nat_only = "table ip nat {\n  chain POSTROUTING {\n    type nat hook postrouting priority 100; policy accept;\n  }\n}\n"
    assert parse_nft_ruleset_inbound(nft_nat_only)["input_filtered"] is False
    nft_real = "table inet filter {\n  chain input {\n    type filter hook input priority 0; policy drop;\n  }\n}\n"
    assert parse_nft_ruleset_inbound(nft_real)["input_filtered"] is True
