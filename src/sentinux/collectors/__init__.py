"""Security collectors for OS detection, hardening, packages/CVE, and network analysis."""

from sentinux.collectors.hardening import run_hardening_collectors
from sentinux.collectors.hardware import collect_hardware_info
from sentinux.collectors.network import collect_network_audit, scan_payload_for_sensitive_leaks
from sentinux.collectors.os_detect import classify_distro_family, detect_os, parse_os_release
from sentinux.collectors.packages import collect_package_audit

__all__ = [
    "classify_distro_family",
    "collect_hardware_info",
    "collect_network_audit",
    "collect_package_audit",
    "detect_os",
    "parse_os_release",
    "run_hardening_collectors",
    "scan_payload_for_sensitive_leaks",
]
