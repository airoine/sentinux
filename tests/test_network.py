"""Tests for inbound/outbound network analyzer and sensitive data leak detection."""

from sentinux.collectors.network import (
    collect_network_audit,
    parse_ss_connections,
    parse_ss_listening,
    parse_tcpdump_capture,
    scan_payload_for_sensitive_leaks,
)
from sentinux.executors.base import CommandResult
from sentinux.models import Severity
from tests.conftest import FakeExecutor


def test_parse_ss_listening_and_exposed_detection():
    sample = (
        'tcp LISTEN 0 128 127.0.0.1:5432 0.0.0.0:* users:(("postgres",pid=412,fd=5))\n'
        'tcp LISTEN 0 128 0.0.0.0:6379 0.0.0.0:* users:(("redis-server",pid=901,fd=6))\n'
        'tcp LISTEN 0 128 [::]:2375 [::]:* users:(("dockerd",pid=222,fd=9))\n'
    )
    sockets = parse_ss_listening(sample)
    assert len(sockets) == 3
    by_port = {s.local_port: s for s in sockets}
    assert by_port[5432].exposed_externally is False
    assert by_port[6379].exposed_externally is True
    assert by_port[6379].process_name == "redis-server"
    assert by_port[2375].exposed_externally is True


def test_parse_ss_outbound_plaintext_and_suspicious_ports():
    sample = (
        'tcp 0 0 192.168.1.20:51234 93.184.216.34:80 users:(("curl",pid=3100,fd=3))\n'
        'tcp 0 0 192.168.1.20:51235 198.51.100.12:4444 users:(("nc",pid=3101,fd=3))\n'
        'tcp 0 0 192.168.1.20:51236 1.1.1.1:443 users:(("firefox",pid=2000,fd=12))\n'
    )
    conns = parse_ss_connections(sample)
    assert len(conns) == 3
    by_port = {c.remote_port: c for c in conns}
    assert by_port[80].suspicious_reason is not None
    assert by_port[4444].suspicious_reason is not None
    assert by_port[443].is_encrypted_protocol is True
    assert by_port[443].suspicious_reason is None


def test_scan_payload_detects_and_redacts_sensitive_leaks():
    # Synthetic test secrets (not real credentials)
    raw_http = (
        "POST /upload HTTP/1.1\r\n"
        "Host: insecure.example.org\r\n"
        "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.fake\r\n"
        "Content-Type: application/x-www-form-urlencoded\r\n\r\n"
        "password=SuperSecretValue99&api_key=sk-test1234567890abcdefghij\r\n"
        "AWS=AKIAIOSFODNN7EXAMPLE\r\n"
    )
    alerts = scan_payload_for_sensitive_leaks(raw_http, source="10.0.0.5:50000", destination="93.184.216.34:80")
    types = {a.leak_type for a in alerts}
    assert "http_authorization" in types
    assert "cleartext_password" in types
    assert "api_key_token" in types
    assert "aws_access_key" in types

    # Ensure raw secret values are never left unmasked in redacted_sample
    for alert in alerts:
        assert "SuperSecretValue99" not in alert.redacted_sample
        assert "AKIAIOSFODNN7EXAMPLE" not in alert.redacted_sample
        assert "sk-test1234567890abcdefghij" not in alert.redacted_sample


def test_parse_tcpdump_extracts_dns_and_leaks():
    capture = (
        "12:00:01.100000 IP 10.0.0.5.54321 > 1.1.1.1.53: 1234+ A? tracker.bad-domain.test. (32)\n"
        "12:00:02.200000 IP 10.0.0.5.54322 > 93.184.216.34.80: Flags [P.]\n"
        "GET /login?password=MyPlainPassword42 HTTP/1.1\n"
    )
    alerts, dns = parse_tcpdump_capture(capture)
    assert "tracker.bad-domain.test" in dns
    assert len(alerts) >= 1
    assert alerts[0].leak_type == "cleartext_password"


def test_collect_network_audit_flags_tmp_binary_outbound():
    ex = FakeExecutor(
        files={"/etc/resolv.conf": "nameserver 1.1.1.1\n"},
        commands={
            "ss -tulnpH": CommandResult(
                "ss", 0, 'tcp LISTEN 0 128 0.0.0.0:2375 0.0.0.0:* users:(("dockerd",pid=500,fd=4))\n', ""
            ),
            "ss -tunpH state established": CommandResult(
                "ss", 0, 'tcp 0 0 192.168.1.5:42000 198.51.100.77:443 users:(("dropper",pid=999,fd=3))\n', ""
            ),
            "readlink -f /proc/$p/exe": CommandResult("exe", 0, "999 /tmp/dropper\n", ""),
        },
    )
    net, findings = collect_network_audit(ex, capture_seconds=0)
    assert net.dns_servers == ["1.1.1.1"]
    ids = {f.id for f in findings}
    assert "network-suspicious-outbound" in ids
    assert "network-sensitive-exposed-ports" in ids
    susp = next(f for f in findings if f.id == "network-suspicious-outbound")
    assert susp.severity == Severity.CRITICAL
