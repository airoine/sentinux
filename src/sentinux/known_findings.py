"""Persistent triage store for known/accepted findings and full audit trail history."""

from __future__ import annotations

import getpass
from datetime import UTC, datetime

from sentinux.config import get_known_findings_file
from sentinux.models import (
    AuditReport,
    Finding,
    KnownFindingHistoryEvent,
    KnownFindingRule,
    KnownFindingsStore,
    Severity,
)


def _default_actor() -> str:
    try:
        return getpass.getuser()
    except Exception:
        return "user"


def load_known_store() -> KnownFindingsStore:
    """Load active known-finding rules and complete history from disk."""
    path = get_known_findings_file()
    if not path.exists():
        return KnownFindingsStore()
    try:
        return KnownFindingsStore.model_validate_json(path.read_text(encoding="utf-8"))
    except Exception:
        return KnownFindingsStore()


def save_known_store(store: KnownFindingsStore) -> None:
    """Persist the known-findings store to disk."""
    path = get_known_findings_file()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(store.model_dump_json(indent=2), encoding="utf-8")


def find_matching_rule(
    store: KnownFindingsStore,
    finding_id: str,
    target_label: str,
) -> KnownFindingRule | None:
    """Find an active known-finding rule matching target_label (or global '*')."""
    exact = next(
        (r for r in store.active if r.finding_id == finding_id and r.target_label == target_label),
        None,
    )
    if exact:
        return exact
    return next(
        (r for r in store.active if r.finding_id == finding_id and r.target_label == "*"),
        None,
    )


def apply_known_findings(
    findings: list[Finding],
    target_label: str,
    store: KnownFindingsStore | None = None,
) -> list[Finding]:
    """Downgrade any finding matching an active known rule to Severity.KNOWN while keeping it visible."""
    loaded = store or load_known_store()
    if not loaded.active:
        return findings

    for finding in findings:
        rule = find_matching_rule(loaded, finding.id, target_label)
        if rule:
            if not finding.is_known:
                finding.original_severity = (
                    finding.original_severity
                    if finding.original_severity and finding.original_severity != Severity.KNOWN
                    else finding.severity
                )
            finding.severity = Severity.KNOWN
            finding.is_known = True
            finding.known_reason = rule.reason
            finding.known_at = rule.acknowledged_at
    return findings


def mark_finding_known(
    report: AuditReport,
    finding_id: str,
    *,
    reason: str = "",
    actor: str = "",
    scope_all_targets: bool = False,
) -> tuple[AuditReport, KnownFindingRule]:
    """Validate a finding as known (non-critical), update the report, and log to history."""
    finding = next((f for f in report.findings if f.id == finding_id), None)
    if not finding:
        raise KeyError(f"Faille/observation introuvable dans le rapport : {finding_id}")

    now = datetime.now(UTC).isoformat()
    resolved_actor = actor or _default_actor()
    target_scope = "*" if scope_all_targets else report.target_label

    orig_sev = (
        finding.original_severity
        if finding.original_severity and finding.original_severity != Severity.KNOWN
        else (finding.severity if finding.severity != Severity.KNOWN else Severity.INFO)
    )

    finding.original_severity = orig_sev
    finding.severity = Severity.KNOWN
    finding.is_known = True
    finding.known_reason = reason.strip()
    finding.known_at = now

    store = load_known_store()
    # Replace any existing active rule for the same (finding_id, target_scope)
    store.active = [
        r
        for r in store.active
        if not (r.finding_id == finding_id and r.target_label == target_scope)
    ]
    rule = KnownFindingRule(
        finding_id=finding_id,
        target_label=target_scope,
        title=finding.title,
        category=finding.category,
        original_severity=orig_sev,
        reason=reason.strip(),
        acknowledged_at=now,
        acknowledged_by=resolved_actor,
        report_id=report.report_id,
    )
    store.active.insert(0, rule)
    store.history.insert(
        0,
        KnownFindingHistoryEvent(
            timestamp=now,
            action="acknowledged",
            finding_id=finding_id,
            target_label=target_scope,
            title=finding.title,
            original_severity=orig_sev,
            reason=reason.strip(),
            actor=resolved_actor,
            report_id=report.report_id,
        ),
    )
    save_known_store(store)
    return report, rule


def reset_known_finding(
    finding_id: str,
    *,
    target_label: str = "local",
    report: AuditReport | None = None,
    reason: str = "",
    actor: str = "",
) -> tuple[bool, AuditReport | None]:
    """Remove a finding from active known rules, log the reset in history, and optionally restore it in a report."""
    store = load_known_store()
    matched = [
        r
        for r in store.active
        if r.finding_id == finding_id and (r.target_label == target_label or r.target_label == "*")
    ]
    if not matched:
        return False, report

    now = datetime.now(UTC).isoformat()
    resolved_actor = actor or _default_actor()
    removed_rule = matched[0]

    store.active = [
        r
        for r in store.active
        if not (
            r.finding_id == finding_id
            and (r.target_label == target_label or r.target_label == "*")
        )
    ]
    store.history.insert(
        0,
        KnownFindingHistoryEvent(
            timestamp=now,
            action="reset",
            finding_id=finding_id,
            target_label=removed_rule.target_label,
            title=removed_rule.title,
            original_severity=removed_rule.original_severity,
            reason=reason.strip() or "Réinitialisé pour retraitement lors des prochaines analyses",
            actor=resolved_actor,
            report_id=report.report_id if report else removed_rule.report_id,
        ),
    )
    save_known_store(store)

    if report is not None and removed_rule.target_label in (report.target_label, "*"):
        for finding in report.findings:
            if finding.id == finding_id and finding.is_known:
                finding.severity = finding.original_severity or removed_rule.original_severity
                finding.is_known = False
                finding.known_reason = ""
                finding.known_at = None

    return True, report
