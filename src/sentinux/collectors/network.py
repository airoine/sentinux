"""Inbound & outbound network security analyzer with sensitive data leak detection."""

from __future__ import annotations

import ipaddress
import re
import shlex

from sentinux.executors.base import CommandExecutor
from sentinux.models import (
    Finding,
    ListeningSocket,
    NetworkAuditResult,
    NetworkConnection,
    SensitiveLeakAlert,
    Severity,
)

# Ports commonly using encrypted transport
ENCRYPTED_PORTS = {22, 443, 465, 587, 636, 853, 989, 990, 993, 995, 8443, 51820, 1194}

# Always-encrypted or binary control ports skipped during tcpdump plaintext payload inspection
# (587 STARTTLS is intentionally not skipped; DNS queries on 53/5353 are extracted separately)
TCPDUMP_SKIP_PAYLOAD_PORTS = {
    22,
    53,
    123,
    443,
    465,
    636,
    853,
    989,
    990,
    993,
    995,
    1194,
    5353,
    8443,
    51820,
}

# Plaintext protocols where credentials or personal data can leak on the wire
PLAINTEXT_PORTS: dict[int, str] = {
    21: "FTP (non chiffré)",
    23: "Telnet (non chiffré)",
    25: "SMTP (potentiellement en clair)",
    80: "HTTP (non chiffré)",
    110: "POP3 (non chiffré)",
    143: "IMAP (non chiffré)",
    389: "LDAP (non chiffré)",
    2375: "Docker API sans TLS (très critique)",
}

# Ports often associated with reverse shells, C2, IRC bots, or crypto-mining
SUSPICIOUS_REMOTE_PORTS: dict[int, str] = {
    1337: "Port non standard souvent utilisé par des backdoors/tests",
    3333: "Port fréquemment utilisé par des pools de minage (Stratum)",
    4444: "Port par défaut fréquent de reverse shells (Metasploit)",
    5555: "Port ADB / backdoor fréquent",
    6667: "IRC en clair (parfois utilisé par des botnets)",
    9001: "Port Tor / relais inhabituel",
    31337: "Port historiquement associé aux backdoors",
}

# Services that should rarely be exposed on 0.0.0.0 / :: directly to the network
SENSITIVE_EXPOSED_PORTS: dict[int, tuple[Severity, str]] = {
    23: (Severity.CRITICAL, "Telnet exposé sur le réseau (aucun chiffrement)"),
    2375: (Severity.CRITICAL, "Daemon Docker exposé sans TLS (prise de contrôle root instantanée)"),
    3306: (Severity.HIGH, "Base de données MySQL/MariaDB exposée sur le réseau"),
    5432: (Severity.HIGH, "Base de données PostgreSQL exposée sur le réseau"),
    6379: (Severity.CRITICAL, "Redis exposé sur le réseau (souvent sans authentification)"),
    27017: (Severity.HIGH, "MongoDB exposé sur le réseau"),
    9200: (Severity.HIGH, "Elasticsearch exposé sur le réseau"),
    5900: (Severity.HIGH, "Serveur VNC exposé sur le réseau"),
    11211: (Severity.HIGH, "Memcached exposé sur le réseau"),
    11434: (Severity.MEDIUM, "Serveur Ollama exposé au réseau (vérifiez si intentionnel)"),
    445: (Severity.MEDIUM, "Partage SMB exposé sur le réseau"),
}

# Sensitive data leak regex patterns for plaintext packet/payload inspection
SENSITIVE_LEAK_PATTERNS: list[tuple[str, Severity, re.Pattern[str], str]] = [
    (
        "private_key",
        Severity.CRITICAL,
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
        "Clé cryptographique privée détectée en clair dans le trafic réseau !",
    ),
    (
        "aws_access_key",
        Severity.CRITICAL,
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        "Clé d'accès AWS (AKIA...) détectée en clair dans un flux réseau.",
    ),
    (
        "api_key_token",
        Severity.CRITICAL,
        re.compile(r"\b(?:sk-[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z_-]{30,})\b"),
        "Clé API (OpenAI / GitHub / Google) transmise en clair sur le réseau.",
    ),
    (
        "http_authorization",
        Severity.HIGH,
        re.compile(r"(?i)Authorization:\s*(?:Basic|Bearer)\s+[A-Za-z0-9._~+/=-]{8,}"),
        "En-tête d'authentification HTTP (Basic/Bearer) envoyé sans chiffrement TLS.",
    ),
    (
        "cleartext_password",
        Severity.HIGH,
        re.compile(r"(?i)\b(?:password|passwd|pwd|api_key|secret|access_token)\s*[:=]\s*[^\s&;\"']{4,}"),
        "Mot de passe ou secret potentiel transmis en clair sur le réseau.",
    ),
    (
        "email_plaintext",
        Severity.LOW,
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        "Adresse e-mail observée dans un flux réseau non chiffré.",
    ),
]


def _redact_match(text: str) -> str:
    """Safely mask a matched secret so raw credentials are never stored or sent to an AI."""
    cleaned = text.strip().replace("\r", " ").replace("\n", " ")
    if len(cleaned) <= 8:
        return "***REDACTED***"
    return f"{cleaned[:4]}****{cleaned[-3:]}"


def _luhn_valid(digits: str) -> bool:
    total = 0
    reverse_digits = digits[::-1]
    for i, ch in enumerate(reverse_digits):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _is_plausible_plaintext_email(candidate: str, text: str, start: int, end: int) -> bool:
    """Filter out binary/encrypted tcpdump -A noise that accidentally matches an email regex."""
    if ".." in candidate or "@" not in candidate:
        return False
    local, domain = candidate.split("@", 1)
    if len(local) < 2 or len(local) > 64 or len(domain) < 4 or len(domain) > 253:
        return False
    if not (local[0].isalnum() and local[-1].isalnum()):
        return False
    if re.search(r"[._%+-]{2,}", local):
        return False

    labels = domain.split(".")
    if len(labels) < 2:
        return False
    tld = labels[-1]
    if not (2 <= len(tld) <= 12 and tld.isalpha()):
        return False
    # Reject random mixed-case TLDs (e.g. ".mL", ".Au") typical of binary ASCII dumps
    if not (tld.islower() or tld.isupper()):
        return False

    for lbl in labels[:-1]:
        if not lbl or len(lbl) > 63:
            return False
        if not (lbl[0].isalnum() and lbl[-1].isalnum()):
            return False
        if not re.fullmatch(r"[A-Za-z0-9-]+", lbl):
            return False

    # Short 2-letter TLDs require slightly stronger local/domain labels to avoid random collisions
    if len(tld) == 2 and (len(local) < 3 or len(labels[-2]) < 2):
        return False

    # Reject matches embedded directly inside tcpdump -A non-printable dot runs ("..foo@bar.wl..")
    near_left = text[max(0, start - 3) : start]
    near_right = text[end : min(len(text), end + 3)]
    if ".." in near_left or ".." in near_right:
        return False
    surrounding = text[max(0, start - 8) : start] + text[end : min(len(text), end + 8)]
    if surrounding.count(".") >= 5:
        return False
    return True


def scan_payload_for_sensitive_leaks(
    payload_text: str,
    *,
    protocol: str = "plaintext",
    source: str = "local",
    destination: str = "remote",
    process_name: str = "unknown",
) -> list[SensitiveLeakAlert]:
    """Scan captured plaintext traffic for leaked credentials, keys, tokens, or card numbers."""
    alerts: list[SensitiveLeakAlert] = []
    seen_keys: set[tuple[str, str]] = set()

    for leak_type, severity, pattern, description in SENSITIVE_LEAK_PATTERNS:
        for match in pattern.finditer(payload_text):
            if leak_type == "email_plaintext" and not _is_plausible_plaintext_email(
                match.group(0), payload_text, match.start(), match.end()
            ):
                continue
            sample = _redact_match(match.group(0))
            dedup = (leak_type, sample)
            if dedup in seen_keys:
                continue
            seen_keys.add(dedup)
            alerts.append(
                SensitiveLeakAlert(
                    protocol=protocol,
                    direction="outbound",
                    source=source,
                    destination=destination,
                    process_name=process_name,
                    leak_type=leak_type,
                    redacted_sample=sample,
                    severity=severity,
                    description=description,
                )
            )

    # Check potential credit card numbers (16 digits with optional spaces/dashes + Luhn check)
    cc_pattern = re.compile(r"\b(?:\d[ -]*?){13,16}\b")
    for match in cc_pattern.finditer(payload_text):
        digits = re.sub(r"\D", "", match.group(0))
        if 13 <= len(digits) <= 16 and digits[0] in ("3", "4", "5", "6") and _luhn_valid(digits):
            sample = f"{digits[:4]}********{digits[-4:]}"
            dedup = ("credit_card", sample)
            if dedup not in seen_keys:
                seen_keys.add(dedup)
                alerts.append(
                    SensitiveLeakAlert(
                        protocol=protocol,
                        direction="outbound",
                        source=source,
                        destination=destination,
                        process_name=process_name,
                        leak_type="credit_card",
                        redacted_sample=sample,
                        severity=Severity.CRITICAL,
                        description="Numéro de carte bancaire potentiel (validation Luhn) transmis en clair !",
                    )
                )

    return alerts


def _split_host_port(endpoint: str) -> tuple[str, int]:
    """Parse an `ss` endpoint like `127.0.0.1:8080`, `[::]:22`, `*:443`, `0.0.0.0%eth0:53`."""
    ep = endpoint.strip()
    if ep.startswith("["):
        m = re.match(r"^\[([^\]]+)\]:(\d+|\*)$", ep)
        if m:
            addr = m.group(1).split("%", 1)[0]
            port = int(m.group(2)) if m.group(2).isdigit() else 0
            return addr, port
    if ":" in ep:
        addr, port_str = ep.rsplit(":", 1)
        addr = addr.split("%", 1)[0]
        port = int(port_str) if port_str.isdigit() else 0
        return addr, port
    return ep, 0


def _parse_ss_process(text: str) -> tuple[str, int | None]:
    """Extract process name and PID from ss `users:(("sshd",pid=1234,fd=3))`."""
    m = re.search(r'\("([^"]+)",pid=(\d+)', text)
    if m:
        return m.group(1), int(m.group(2))
    return "unknown", None


def _unwrap_ipv4_mapped(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Unwrap IPv4-mapped IPv6 addresses (e.g. ::ffff:127.0.0.1 -> 127.0.0.1)."""
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def _is_private_or_local_ip(addr: str) -> bool:
    cleaned = addr.strip("[]").split("%", 1)[0].strip()
    if cleaned in ("*", "0.0.0.0", "::", "localhost"):
        return True
    try:
        ip = _unwrap_ipv4_mapped(ipaddress.ip_address(cleaned))
        return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast
    except ValueError:
        return False


def _is_exposed_bind(addr: str) -> bool:
    cleaned = addr.strip("[]").split("%", 1)[0].strip().lower()
    if cleaned in ("127.0.0.1", "::1", "127.0.0.53", "127.0.0.54", "localhost"):
        return False
    if cleaned.startswith("127."):
        return False
    try:
        ip = _unwrap_ipv4_mapped(ipaddress.ip_address(cleaned))
        if ip.is_loopback:
            return False
    except ValueError:
        pass
    return True


def parse_ss_listening(output: str) -> list[ListeningSocket]:
    """Parse `ss -tulnpH` output into ListeningSocket objects."""
    sockets: list[ListeningSocket] = []
    seen: set[tuple[str, str, int]] = set()
    for line in output.splitlines():
        parts = line.split()
        if len(parts) < 5:
            continue
        proto = parts[0].lower()
        if proto not in ("tcp", "udp", "tcp6", "udp6"):
            continue
        local_ep = parts[4]
        addr, port = _split_host_port(local_ep)
        if port == 0:
            continue
        key = (proto, addr, port)
        if key in seen:
            continue
        seen.add(key)
        proc_blob = " ".join(parts[6:]) if len(parts) > 6 else ""
        proc_name, pid = _parse_ss_process(proc_blob)
        sockets.append(
            ListeningSocket(
                protocol=proto,
                local_address=addr,
                local_port=port,
                exposed_externally=_is_exposed_bind(addr),
                pid=pid,
                process_name=proc_name,
            )
        )
    return sockets


def parse_ss_connections(
    output: str,
    listening_ports: set[int] | None = None,
) -> list[NetworkConnection]:
    """Parse `ss -tunpH state established` output into NetworkConnection objects."""
    listening_ports = listening_ports or set()
    connections: list[NetworkConnection] = []
    seen: set[tuple[str, str, int, str, int]] = set()

    for line in output.splitlines():
        parts = line.split()
        if len(parts) < 5:
            continue
        proto = parts[0].lower()
        if proto not in ("tcp", "udp", "tcp6", "udp6"):
            continue

        # `ss -tunpH state established` omits the State column -> proto recv-q send-q local peer [process]
        # `ss -tunpH` includes State column -> proto state recv-q send-q local peer [process]
        if parts[1].isdigit():
            state = "ESTAB"
            local_ep = parts[3]
            remote_ep = parts[4]
            proc_blob = " ".join(parts[5:]) if len(parts) > 5 else ""
        else:
            state = parts[1]
            if state in ("LISTEN", "UNCONN"):
                continue
            if len(parts) < 6:
                continue
            local_ep = parts[4]
            remote_ep = parts[5]
            proc_blob = " ".join(parts[6:]) if len(parts) > 6 else ""

        laddr, lport = _split_host_port(local_ep)
        raddr, rport = _split_host_port(remote_ep)
        if not raddr or raddr in ("*", "0.0.0.0", "::"):
            continue

        key = (proto, laddr, lport, raddr, rport)
        if key in seen:
            continue
        seen.add(key)

        proc_name, pid = _parse_ss_process(proc_blob)
        is_priv = _is_private_or_local_ip(raddr)
        direction = "inbound" if (lport in listening_ports and rport > lport) else "outbound"
        target_port = lport if direction == "inbound" else rport
        is_enc = target_port in ENCRYPTED_PORTS

        suspicious_reason: str | None = None
        if direction == "outbound":
            if rport in SUSPICIOUS_REMOTE_PORTS:
                suspicious_reason = SUSPICIOUS_REMOTE_PORTS[rport]
            elif not is_priv and rport in PLAINTEXT_PORTS:
                suspicious_reason = f"Trafic sortant vers Internet en clair : {PLAINTEXT_PORTS[rport]}"

        connections.append(
            NetworkConnection(
                direction=direction,
                protocol=proto,
                local_address=laddr,
                local_port=lport,
                remote_address=raddr,
                remote_port=rport,
                state=state,
                pid=pid,
                process_name=proc_name,
                is_private_ip=is_priv,
                is_encrypted_protocol=is_enc,
                suspicious_reason=suspicious_reason,
            )
        )

    return connections


def _extract_tcpdump_port(endpoint: str) -> int | None:
    """Extract numeric port from a `tcpdump -nn` endpoint like `10.0.0.5.80` or `2001:db8::1.443`."""
    ep = endpoint.strip()
    if not ep or "." not in ep:
        return None
    try:
        ipaddress.ip_address(ep)
        return None
    except ValueError:
        pass
    host, port_str = ep.rsplit(".", 1)
    if not port_str.isdigit():
        return None
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return None
    port = int(port_str)
    return port if 1 <= port <= 65535 else None


def parse_tcpdump_capture(raw_output: str) -> tuple[list[SensitiveLeakAlert], list[str]]:
    """Analyze tcpdump ASCII capture output for sensitive leaks and DNS queries."""
    dns_queries: list[str] = []
    seen_dns: set[str] = set()
    alerts: list[SensitiveLeakAlert] = []

    # Extract DNS queries (e.g. "A? example.com." or "AAAA? api.service.io.")
    dns_re = re.compile(r"\b(?:A|AAAA|TXT|MX|CNAME)\?\s+([A-Za-z0-9._-]+)\.")
    for m in dns_re.finditer(raw_output):
        domain = m.group(1).lower()
        if domain not in seen_dns and "." in domain:
            seen_dns.add(domain)
            dns_queries.append(domain)

    # Split capture into packet blocks starting with timestamp (classic and `-i any` SLL2 formats)
    blocks = re.split(r"(?m)(?=^\d{2}:\d{2}:\d{2}\.\d+\s+(?:[^\n]*?\s)?IP6?\s+)", raw_output)
    for block in blocks:
        if not block.strip():
            continue
        lines = block.splitlines()
        header_line = lines[0]
        payload_body = "\n".join(lines[1:])
        if not payload_body.strip():
            continue
        m = re.search(r"\bIP6?\s+([^\s>]+)\s+>\s+(\S+?)(?::(?:\s|$))", header_line)
        src = m.group(1) if m else "local"
        dst = m.group(2) if m else "remote"
        src_port = _extract_tcpdump_port(src)
        dst_port = _extract_tcpdump_port(dst)
        # Skip always-encrypted / binary control ports (TLS, QUIC/443, SSH, DoT, DNS, VPN)
        if (
            src_port in TCPDUMP_SKIP_PAYLOAD_PORTS
            or dst_port in TCPDUMP_SKIP_PAYLOAD_PORTS
        ):
            continue
        found = scan_payload_for_sensitive_leaks(
            payload_body,
            protocol="tcp/udp-plaintext",
            source=src,
            destination=dst,
        )
        alerts.extend(found)

    # Deduplicate alerts by (leak_type, destination, redacted_sample)
    deduped: list[SensitiveLeakAlert] = []
    seen_alerts: set[tuple[str, str, str]] = set()
    for alert in alerts:
        key = (alert.leak_type, alert.destination, alert.redacted_sample)
        if key not in seen_alerts:
            seen_alerts.add(key)
            deduped.append(alert)

    return deduped, dns_queries[:50]


def _resolve_process_exes(
    executor: CommandExecutor,
    pids: set[int],
) -> dict[int, str]:
    """Read /proc/<pid>/exe for active network processes to detect suspicious paths (/tmp, deleted)."""
    if not pids:
        return {}
    pid_list = " ".join(str(p) for p in sorted(pids)[:40])
    res = executor.run(
        f"for p in {pid_list}; do "
        f"exe=$(readlink -f /proc/$p/exe 2>/dev/null || true); "
        f"[ -n \"$exe\" ] && echo \"$p $exe\"; done"
    )
    mapping: dict[int, str] = {}
    for line in res.stdout.splitlines():
        parts = line.split(None, 1)
        if len(parts) == 2 and parts[0].isdigit():
            mapping[int(parts[0])] = parts[1].strip()
    return mapping


def collect_network_audit(
    executor: CommandExecutor,
    *,
    capture_seconds: int = 0,
) -> tuple[NetworkAuditResult, list[Finding]]:
    """Run inbound/outbound network inspection and optional traffic/leak capture."""
    notes: list[str] = [
        "Transparence TLS/HTTPS : pour le trafic chiffré, Sentinux analyse les métadonnées "
        "(processus source, destination IP/port, DNS) sans casser le chiffrement. "
        "L'inspection de contenu sensible s'applique aux flux non chiffrés."
    ]

    # 1. Listening sockets
    listen_res = executor.run("ss -tulnpH 2>/dev/null || ss -tulnH 2>/dev/null")
    listening = parse_ss_listening(listen_res.stdout)
    listening_ports = {s.local_port for s in listening}

    # 2. Active established connections
    conn_res = executor.run("ss -tunpH state established 2>/dev/null || ss -tunH state established 2>/dev/null")
    connections = parse_ss_connections(conn_res.stdout, listening_ports=listening_ports)

    # 3. DNS servers
    resolv = executor.read_file("/etc/resolv.conf") or ""
    dns_servers = [
        line.split()[1]
        for line in resolv.splitlines()
        if line.strip().startswith("nameserver ") and len(line.split()) >= 2
    ]

    # 4. Optional timed traffic capture (tcpdump if permitted, else multi-sample socket polling)
    capture_mode = "socket_only"
    leak_alerts: list[SensitiveLeakAlert] = []
    dns_queries: list[str] = []

    if capture_seconds > 0:
        clamped = min(max(capture_seconds, 3), 60)
        has_tcpdump = executor.run("command -v tcpdump >/dev/null 2>&1 && echo yes || echo no")
        if "yes" in has_tcpdump.stdout:
            # Capture non-SSH traffic to avoid capturing our own SSH session!
            cap_cmd = (
                f"timeout {clamped} tcpdump -nn -i any -A -s 1024 -c 500 "
                f"'not port 22' 2>/dev/null || true"
            )
            cap_res = executor.run(cap_cmd, timeout=clamped + 10)
            if cap_res.stdout.strip():
                capture_mode = "tcpdump"
                leak_alerts, dns_queries = parse_tcpdump_capture(cap_res.stdout)
            else:
                capture_mode = "polling"
                notes.append(
                    "Capture tcpdump vide ou sans droits suffisants (lancez avec sudo/root pour "
                    "l'inspection des paquets en clair). Bascule sur échantillonnage des sockets."
                )
        else:
            capture_mode = "polling"
            notes.append(
                "tcpdump n'est pas installé sur la cible : utilisation de l'échantillonnage de sockets "
                "(installez tcpdump + droits sudo pour inspecter les fuites en clair dans les paquets)."
            )

        if capture_mode == "polling":
            samples = max(2, min(clamped // 2, 10))
            poll_cmd = (
                f"for i in $(seq 1 {samples}); do "
                f"ss -tunpH state established 2>/dev/null; sleep 1; done"
            )
            poll_res = executor.run(poll_cmd, timeout=samples + 10)
            extra = parse_ss_connections(poll_res.stdout, listening_ports=listening_ports)
            existing_keys = {
                (c.protocol, c.local_address, c.local_port, c.remote_address, c.remote_port)
                for c in connections
            }
            for conn in extra:
                key = (conn.protocol, conn.local_address, conn.local_port, conn.remote_address, conn.remote_port)
                if key not in existing_keys:
                    existing_keys.add(key)
                    connections.append(conn)

    # 5. Enrich processes with /proc/<pid>/exe and flag suspicious executable paths
    pids = {s.pid for s in listening if s.pid} | {c.pid for c in connections if c.pid}
    exe_map = _resolve_process_exes(executor, pids)
    for s in listening:
        if s.pid and s.pid in exe_map:
            s.exe_path = exe_map[s.pid]
    for c in connections:
        if c.pid and c.pid in exe_map:
            c.exe_path = exe_map[c.pid]
            if any(marker in c.exe_path for marker in ("/tmp/", "/var/tmp/", "/dev/shm/", "(deleted)")):
                c.suspicious_reason = (
                    f"Processus réseau exécuté depuis un emplacement suspect : {c.exe_path}"
                )

    result = NetworkAuditResult(
        listening_sockets=listening,
        connections=connections,
        dns_servers=dns_servers,
        dns_queries_observed=dns_queries,
        leak_alerts=leak_alerts,
        capture_mode=capture_mode,
        capture_duration_seconds=capture_seconds,
        notes=notes,
    )

    findings = build_network_findings(result)
    _ = shlex
    return result, findings


def build_network_findings(net: NetworkAuditResult) -> list[Finding]:
    """Convert network audit observations into actionable security findings."""
    findings: list[Finding] = []

    sev_rank = {
        Severity.INFO: 0,
        Severity.LOW: 1,
        Severity.MEDIUM: 2,
        Severity.HIGH: 3,
        Severity.CRITICAL: 4,
    }

    # 1. Sensitive data leaks in plaintext traffic
    if net.leak_alerts:
        highest = max((a.severity for a in net.leak_alerts), key=lambda x: sev_rank[x])
        evidence = "\n".join(
            f"[{a.severity.value.upper()}] {a.leak_type} -> {a.destination} (échantillon masqué: {a.redacted_sample})"
            for a in net.leak_alerts[:15]
        )
        findings.append(
            Finding(
                id="network-sensitive-data-leak",
                category="data_leak",
                severity=highest,
                title=f"{len(net.leak_alerts)} fuite(s) potentielle(s) de données sensibles en clair sur le réseau",
                summary="Des motifs sensibles (clés API, mots de passe, tokens ou données personnelles) ont été observés dans du trafic non chiffré.",
                evidence=evidence,
                explanation=(
                    "Des données sensibles transmises sans chiffrement TLS peuvent être interceptées "
                    "sur le réseau local, par un fournisseur d'accès ou indiquer une exfiltration."
                ),
                recommendation=(
                    "Identifier immédiatement le processus/application à l'origine du flux, révoquer les "
                    "identifiants/clés exposés et imposer HTTPS/TLS."
                ),
            )
        )

    # 2. Suspicious outbound connections
    suspicious_conns = [c for c in net.connections if c.suspicious_reason]
    if suspicious_conns:
        has_bad_exe = any("emplacement suspect" in (c.suspicious_reason or "") for c in suspicious_conns)
        evidence = "\n".join(
            f"{c.process_name} (PID {c.pid or '?'}) -> {c.remote_address}:{c.remote_port} : {c.suspicious_reason}"
            for c in suspicious_conns[:15]
        )
        findings.append(
            Finding(
                id="network-suspicious-outbound",
                category="network",
                severity=Severity.CRITICAL if has_bad_exe else Severity.HIGH,
                title=f"{len(suspicious_conns)} connexion(s) réseau sortante(s) suspecte(s) ou non chiffrée(s)",
                summary="Certains processus communiquent sur des ports non chiffrés ou suspects vers l'extérieur.",
                evidence=evidence,
                explanation=(
                    "Les connexions sortantes vers des ports en clair ou depuis des binaires temporaires "
                    "peuvent révéler un logiciel mal configuré ou un programme malveillant."
                ),
                recommendation="Vérifier chaque processus concerné (`ps -fp <PID>`), bloquer la destination au pare-feu si illégitime.",
            )
        )

    # 3. Sensitive services listening on external interfaces
    exposed_sensitive: list[tuple[ListeningSocket, Severity, str]] = []
    for sock in net.listening_sockets:
        if sock.exposed_externally and sock.local_port in SENSITIVE_EXPOSED_PORTS:
            sev, desc = SENSITIVE_EXPOSED_PORTS[sock.local_port]
            exposed_sensitive.append((sock, sev, desc))

    if exposed_sensitive:
        highest = max((s for _, s, _ in exposed_sensitive), key=lambda x: sev_rank[x])
        evidence = "\n".join(
            f"{sock.protocol} {sock.local_address}:{sock.local_port} ({sock.process_name}) — {desc}"
            for sock, _, desc in exposed_sensitive
        )
        findings.append(
            Finding(
                id="network-sensitive-exposed-ports",
                category="network",
                severity=highest,
                title=f"{len(exposed_sensitive)} service(s) sensible(s) exposé(s) sur toutes les interfaces réseau",
                summary="Des services internes (base de données, Docker, VNC, etc.) écoutent au-delà de localhost.",
                evidence=evidence,
                explanation=(
                    "Un service qui n'a besoin que d'un accès local devrait écouter uniquement sur 127.0.0.1 "
                    "ou être strictement filtré par le pare-feu."
                ),
                recommendation="Restreindre l'écoute à 127.0.0.1 dans la configuration du service ou bloquer le port dans UFW/firewalld.",
            )
        )

    return findings
