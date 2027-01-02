"""Baseline diff engine comparing an audit report against a previous report."""

from __future__ import annotations

from sentinux.models import AuditDiff, AuditReport, Severity

SEV_RANK: dict[Severity, int] = {
    Severity.KNOWN: 0,
    Severity.INFO: 1,
    Severity.LOW: 2,
    Severity.MEDIUM: 3,
    Severity.HIGH: 4,
    Severity.CRITICAL: 5,
}


EPHEMERAL_UDP_PORT_MIN = 32768


def _exposed_ports_set(report: AuditReport) -> dict[str, str]:
    """Return mapping of canonical port key -> readable label for externally exposed listeners.

    Transient ephemeral UDP client/WebRTC/QUIC/mDNS sockets (port >= 32768) are excluded from
    baseline drift so rotating browser/mDNS sockets do not trigger false regression alerts.
    All TCP listeners and all well-known/registered UDP ports (< 32768) remain tracked.
    """
    out: dict[str, str] = {}
    if not report.network:
        return out
    for s in report.network.listening_sockets:
        if not s.exposed_externally:
            continue
        proto = s.protocol.lower()
        if proto.startswith("udp") and s.local_port >= EPHEMERAL_UDP_PORT_MIN:
            continue
        key = f"{proto}/{s.local_address}:{s.local_port}"
        out[key] = f"{proto.upper()} {s.local_address}:{s.local_port} ({s.process_name})"
    return out


def _cves_map(report: AuditReport) -> dict[str, str]:
    enriched = any(v.fix_available is not None for v in report.vulnerabilities)
    return {
        f"{v.cve_id}:{v.package_name}": f"{v.cve_id} ({v.package_name} {v.installed_version})"
        for v in report.vulnerabilities
        if (v.fix_available is True if enriched else v.fix_available is not False)
    }


def compute_audit_diff(current: AuditReport, previous: AuditReport) -> AuditDiff:
    """Compute regressions, newly detected findings, resolved findings, port & CVE drift."""
    prev_by_id = {f.id: f for f in previous.findings}
    curr_by_id = {f.id: f for f in current.findings}

    new_ids: list[str] = []
    new_titles: list[str] = []
    resolved_ids: list[str] = []
    resolved_titles: list[str] = []
    escalations: list[str] = []
    has_serious_new = False

    for fid, f in curr_by_id.items():
        if fid not in prev_by_id:
            if not f.is_known:
                new_ids.append(fid)
                new_titles.append(f"[{f.severity.value.upper()}] {f.title} ({fid})")
                if f.severity in (Severity.CRITICAL, Severity.HIGH):
                    has_serious_new = True
        else:
            prev_f = prev_by_id[fid]
            if not f.is_known and SEV_RANK.get(f.severity, 0) > SEV_RANK.get(prev_f.severity, 0):
                escalations.append(
                    f"{f.title} ({fid}): {prev_f.severity.value.upper()} -> {f.severity.value.upper()}"
                )
                if f.severity in (Severity.CRITICAL, Severity.HIGH):
                    has_serious_new = True

    for fid, prev_f in prev_by_id.items():
        if fid not in curr_by_id and not prev_f.is_known:
            resolved_ids.append(fid)
            resolved_titles.append(f"[{prev_f.severity.value.upper()}] {prev_f.title} ({fid})")

    prev_ports = _exposed_ports_set(previous)
    curr_ports = _exposed_ports_set(current)
    new_ports = [curr_ports[k] for k in sorted(curr_ports.keys() - prev_ports.keys())]
    closed_ports = [prev_ports[k] for k in sorted(prev_ports.keys() - curr_ports.keys())]

    prev_cves = _cves_map(previous)
    curr_cves = _cves_map(current)
    new_cves = [curr_cves[k] for k in sorted(curr_cves.keys() - prev_cves.keys())]
    resolved_cves = [prev_cves[k] for k in sorted(prev_cves.keys() - curr_cves.keys())]

    prev_leaks = len(previous.network.leak_alerts) if previous.network else 0
    curr_leaks = len(current.network.leak_alerts) if current.network else 0
    new_leaks = max(0, curr_leaks - prev_leaks)

    score_delta = current.security_score - previous.security_score
    has_regressions = bool(
        has_serious_new
        or score_delta < 0
        or new_ports
        or new_cves
        or new_leaks > 0
        or escalations
    )

    return AuditDiff(
        previous_report_id=previous.report_id,
        previous_created_at=previous.created_at,
        previous_score=previous.security_score,
        previous_grade=previous.risk_grade,
        score_delta=score_delta,
        new_findings=new_ids,
        new_finding_titles=new_titles,
        resolved_findings=resolved_ids,
        resolved_finding_titles=resolved_titles,
        severity_escalations=escalations,
        new_exposed_ports=new_ports,
        closed_exposed_ports=closed_ports,
        new_cves=new_cves,
        resolved_cves=resolved_cves,
        new_leak_alerts=new_leaks,
        has_regressions=has_regressions,
    )
