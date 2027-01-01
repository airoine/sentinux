"""Read-only remediation script generator for Sentinux.

Sentinux NEVER modifies the target operating system directly. Instead, for any finding
(or user-checked selection of findings), Sentinux uses the configured AI (or safe
built-in templates offline) to produce a clean, commented, safety-checked Bash script
with built-in config backups that simulates (dry-run) by default and requires explicit
--apply (or --exec) to perform any system modification.
"""

from __future__ import annotations

import os
from datetime import UTC, datetime
from pathlib import Path

from sentinux.ai.analyzer import generate_ai_remediation
from sentinux.config import get_scripts_dir
from sentinux.models import (
    AIConfig,
    AIProviderType,
    AuditReport,
    Finding,
    GeneratedScriptItem,
    GeneratedScriptRecord,
    RemediationAction,
    RiskLevel,
)
from sentinux.safety import validate_command_list


def _resolve_remediation_item(
    finding: Finding,
    report: AuditReport,
    *,
    ai_config: AIConfig | None = None,
    use_ai: bool = True,
) -> GeneratedScriptItem:
    """Resolve safe remediation commands for a single finding (AI first if configured, else deterministic)."""
    action: RemediationAction | None = None
    note = ""

    if use_ai and ai_config and ai_config.provider != AIProviderType.NONE:
        if finding.ai_remediation:
            action = finding.ai_remediation
        else:
            ai_action, err = generate_ai_remediation(finding, report.os_info, ai_config)
            if ai_action:
                action = ai_action
            else:
                note = err or ""
                if finding.remediation:
                    action = finding.remediation
                    note = f"{note} (bascule sur le modèle intégré)".strip()
    else:
        action = finding.ai_remediation or finding.remediation

    if not action or not action.commands:
        return GeneratedScriptItem(
            finding_id=finding.id,
            title=finding.title,
            severity=finding.severity.value,
            risk_level=RiskLevel.LOW,
            source="manual",
            status="manual_only",
            description=finding.recommendation or finding.summary,
            note=note or "Vérification / action manuelle recommandée (aucune commande automatique sûre).",
        )

    verdict = validate_command_list(action.commands)
    if not verdict.allowed:
        return GeneratedScriptItem(
            finding_id=finding.id,
            title=action.title or finding.title,
            severity=finding.severity.value,
            risk_level=RiskLevel.CRITICAL,
            source=action.source,
            status="blocked",
            description=action.description,
            commands=[],
            note=f"BLOQUÉ par le garde-fou de sécurité : {'; '.join(verdict.reasons)}",
        )

    return GeneratedScriptItem(
        finding_id=finding.id,
        title=action.title or finding.title,
        severity=finding.severity.value,
        risk_level=verdict.risk_level,
        source=action.source,
        status="ready",
        description=action.description or finding.recommendation,
        commands=list(action.commands),
        files_affected=list(action.files_affected),
        crash_warning=action.crash_warning,
        rollback_hint=action.rollback_hint,
        note=note,
    )


def _render_bash_script(
    report: AuditReport,
    items: list[GeneratedScriptItem],
    *,
    ai_provider: str = "none",
) -> str:
    """Render a well-commented, auditable Bash script (dry-run by default; --apply / --exec to execute)."""
    now = datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
    has_backups = any(
        item.status == "ready" and bool(item.commands) and bool(item.files_affected)
        for item in items
    )
    apply_option_desc = (
        "  --apply, --exec   Appliquer réellement les commandes (avec sauvegardes)"
        if has_backups
        else "  --apply, --exec   Appliquer réellement les commandes"
    )
    lines: list[str] = [
        "#!/usr/bin/env bash",
        "# ==============================================================================",
        "# Sentinux — Script de correction généré (application strictement lecture seule)",
        f"# Date        : {now}",
        f"# Rapport ID  : {report.report_id}",
        f"# Cible       : {report.target_label}",
        f"# Système     : {report.os_info.distro_name} ({report.os_info.kernel})",
        f"# Source IA   : {ai_provider}",
        "#",
        "# IMPORTANT — À LIRE AVANT EXÉCUTION :",
        "#   Sentinux ne modifie JAMAIS votre système automatiquement.",
        "#   Par sécurité, ce script simule PAR DÉFAUT (mode DRY-RUN, aucune modification).",
        "#   Relisez attentivement CHAQUE commande ci-dessous avant d'appliquer ce script.",
        "#   Des changements sur SSH, le pare-feu, sysctl ou les paquets peuvent couper",
        "#   un service, interrompre SSH ou déstabiliser la machine.",
        "#",
        "# Utilisation recommandée :",
        "#   1. Simulation par défaut (sans sudo) : bash ce_script.sh",
        "#   2. Application réelle                : sudo bash ce_script.sh --apply",
        "#      (alias accepté : --exec ; simulation explicite : --dry-run / -n)",
        "# ==============================================================================",
        "set -euo pipefail",
        "",
        "usage() {",
        "  cat <<EOF",
        "Utilisation :",
        '  bash "$0"               Simulation par défaut (DRY-RUN, aucune modification)',
        '  sudo bash "$0" --apply  Appliquer réellement les corrections (nécessite root)',
        "",
        "Options :",
        apply_option_desc,
        "  --dry-run, -n     Forcer la simulation sans modification (comportement par défaut)",
        "  -h, --help, -?    Afficher cette aide",
        "EOF",
        "}",
        "",
        "APPLY_REQUESTED=0",
        "DRY_RUN_EXPLICIT=0",
        'for arg in "$@"; do',
        '  case "$arg" in',
        "    --apply|--exec)",
        "      APPLY_REQUESTED=1",
        "      ;;",
        "    --dry-run|-n)",
        "      DRY_RUN_EXPLICIT=1",
        "      ;;",
        r"    -h|--help|-\?)",
        "      usage",
        "      exit 0",
        "      ;;",
        "    *)",
        '      echo "Erreur : option inconnue \'$arg\'." >&2',
        "      usage >&2",
        "      exit 2",
        "      ;;",
        "  esac",
        "done",
        "",
        'if [[ "$APPLY_REQUESTED" -eq 1 && "$DRY_RUN_EXPLICIT" -eq 1 ]]; then',
        '  echo "Erreur : --apply/--exec et --dry-run/-n sont incompatibles." >&2',
        "  exit 2",
        "fi",
        "",
        "DRY_RUN=1",
        'if [[ "$APPLY_REQUESTED" -eq 1 ]]; then',
        "  DRY_RUN=0",
        "fi",
        "",
        'if [[ "$DRY_RUN" -eq 1 ]]; then',
        '  echo "[Sentinux] Mode SIMULATION (DRY-RUN) actif par défaut — aucune modification ne sera appliquée."',
        '  echo "[Sentinux] Pour appliquer réellement ces changements : sudo bash $0 --apply  (alias : --exec)"',
        'elif [[ "$EUID" -ne 0 ]]; then',
        '  echo "Erreur : l\'application réelle nécessite les droits root (ex. sudo bash $0 --apply)." >&2',
        "  exit 1",
        "fi",
        "",
    ]

    if has_backups:
        lines.extend(
            [
                'BACKUP_DIR="/var/backups/sentinux-$(date +%Y%m%d-%H%M%S)"',
                "BACKUPS_DONE=0",
                "",
                "backup_file() {",
                '  local target="$1"',
                '  if [[ -e "$target" ]]; then',
                '    if [[ "$DRY_RUN" -eq 1 ]]; then',
                '      echo "[DRY-RUN] Sauvegarderait : $target -> $BACKUP_DIR$target"',
                "    else",
                '      mkdir -p "$BACKUP_DIR$(dirname "$target")"',
                '      cp -a "$target" "$BACKUP_DIR$target"',
                "      BACKUPS_DONE=$((BACKUPS_DONE + 1))",
                '      echo "[BACKUP] $target -> $BACKUP_DIR$target"',
                "    fi",
                "  fi",
                "}",
                "",
            ]
        )

    lines.extend(
        [
            "run_cmd() {",
            '  local cmd="$1"',
            '  if [[ "$DRY_RUN" -eq 1 ]]; then',
            '    echo "[DRY-RUN] $ $cmd"',
            "  else",
            '    echo "[EXEC] $ $cmd"',
            '    bash -c "$cmd"',
            "  fi",
            "}",
            "",
            'echo "=================================================================="',
            'if [[ "$DRY_RUN" -eq 1 ]]; then',
            '  echo "Sentinux — Simulation du script de correction (DRY-RUN par défaut)"',
            "else",
            '  echo "Sentinux — Exécution du script de correction (mode APPLY)"',
            (
                '  echo "Sauvegardes des fichiers modifiés dans : $BACKUP_DIR"'
                if has_backups
                else '  echo "Aucune sauvegarde /var/backups nécessaire (aucun fichier de configuration modifié directement)."'
            ),
            "fi",
            'echo "=================================================================="',
            "",
        ]
    )

    for idx, item in enumerate(items, 1):
        lines.append("# ------------------------------------------------------------------------------")
        lines.append(
            f"# [{idx}] [{item.severity.upper()}] {item.title} ({item.finding_id})"
        )
        lines.append(
            f"# Source : {item.source} | Niveau de risque : {item.risk_level.value.upper()} | Statut : {item.status}"
        )
        if item.description:
            for d_line in item.description.splitlines():
                lines.append(f"# Explication : {d_line}")
        if item.crash_warning:
            lines.append(f"# ATTENTION   : {item.crash_warning}")
        if item.rollback_hint:
            lines.append(f"# Rollback    : {item.rollback_hint}")
        if item.note:
            lines.append(f"# Note        : {item.note}")
        lines.append("# ------------------------------------------------------------------------------")

        if item.status != "ready" or not item.commands:
            lines.append(f'echo ">>> [{idx}] {item.finding_id} : action manuelle requise (aucune commande générée)"')
            lines.append("")
            continue

        safe_title = item.title.replace('"', "'")
        lines.append('echo ""')
        lines.append(f'echo ">>> [{idx}] {safe_title}"')
        for fpath in item.files_affected:
            safe_path = fpath.replace('"', "")
            lines.append(f'backup_file "{safe_path}"')
        for cmd in item.commands:
            # Escape single quotes safely for single-quoted shell string argument to run_cmd
            escaped = cmd.replace("'", "'\"'\"'")
            lines.append(f"run_cmd '{escaped}'")
        lines.append("")

    lines.extend(
        [
            'echo ""',
            'echo "=================================================================="',
            'if [[ "$DRY_RUN" -eq 1 ]]; then',
            '  echo "[DRY-RUN] Fin de la simulation. Aucune modification effectuée."',
            '  echo "[DRY-RUN] Pour appliquer réellement : sudo bash $0 --apply  (alias : --exec)"',
            "else",
            *(
                [
                    '  if [[ "$BACKUPS_DONE" -gt 0 ]]; then',
                    '    echo "Script terminé. $BACKUPS_DONE sauvegarde(s) conservée(s) dans : $BACKUP_DIR"',
                    "  else",
                    '    echo "Script terminé. Aucun fichier cible préexistant à sauvegarder dans $BACKUP_DIR."',
                    "  fi",
                ]
                if has_backups
                else ['  echo "Script terminé."']
            ),
            "fi",
            'echo "=================================================================="',
            "",
        ]
    )
    return "\n".join(lines)


def generate_remediation_script(
    report: AuditReport,
    selected_finding_ids: list[str],
    *,
    ai_config: AIConfig | None = None,
    use_ai: bool = True,
    output_path: Path | None = None,
) -> GeneratedScriptRecord:
    """Generate and persist a ready-to-review Bash script for the selected findings (read-only)."""
    findings_by_id = {f.id: f for f in report.findings}
    unique_ids = list(dict.fromkeys(selected_finding_ids))
    items: list[GeneratedScriptItem] = []

    for fid in unique_ids:
        finding = findings_by_id.get(fid)
        if not finding:
            items.append(
                GeneratedScriptItem(
                    finding_id=fid,
                    title=f"Problème inconnu ({fid})",
                    status="manual_only",
                    note="Identifiant introuvable dans le rapport.",
                )
            )
            continue
        items.append(_resolve_remediation_item(finding, report, ai_config=ai_config, use_ai=use_ai))

    provider_label = ai_config.provider.value if (use_ai and ai_config) else "none"
    script_text = _render_bash_script(report, items, ai_provider=provider_label)

    record = GeneratedScriptRecord(
        report_id=report.report_id,
        target_label=report.target_label,
        distro_name=report.os_info.distro_name,
        ai_provider=provider_label,
        script_content=script_text,
        items=items,
    )

    scripts_dir = get_scripts_dir()
    target_script = output_path or (scripts_dir / f"{record.script_id}.sh")
    target_script.parent.mkdir(parents=True, exist_ok=True)
    target_script.write_text(script_text, encoding="utf-8")
    try:
        os.chmod(target_script, 0o700)
    except OSError:
        pass
    record.script_path = str(target_script)

    # Save metadata JSON alongside scripts for history view
    meta_file = scripts_dir / f"{record.script_id}.json"
    meta_file.write_text(record.model_dump_json(indent=2), encoding="utf-8")
    return record


def list_generated_scripts() -> list[GeneratedScriptRecord]:
    """Return previously generated remediation scripts (newest first)."""
    records: list[GeneratedScriptRecord] = []
    for path in sorted(get_scripts_dir().glob("script-*.json"), key=lambda p: p.stat().st_mtime, reverse=True):
        try:
            records.append(GeneratedScriptRecord.model_validate_json(path.read_text(encoding="utf-8")))
        except Exception:
            continue
    return records


def load_generated_script(script_id_or_path: str) -> GeneratedScriptRecord:
    """Load a previously generated script record by ID, 'latest', or JSON file path."""
    if script_id_or_path == "latest":
        saved = list_generated_scripts()
        if not saved:
            raise FileNotFoundError("Aucun script de correction généré trouvé.")
        return saved[0]

    candidate = Path(script_id_or_path)
    if candidate.is_file() and candidate.suffix == ".json":
        return GeneratedScriptRecord.model_validate_json(candidate.read_text(encoding="utf-8"))

    by_id = get_scripts_dir() / f"{script_id_or_path}.json"
    if by_id.is_file():
        return GeneratedScriptRecord.model_validate_json(by_id.read_text(encoding="utf-8"))

    # Also allow passing the .sh filename or stem
    if script_id_or_path.endswith(".sh"):
        stem = Path(script_id_or_path).stem
        by_stem = get_scripts_dir() / f"{stem}.json"
        if by_stem.is_file():
            return GeneratedScriptRecord.model_validate_json(by_stem.read_text(encoding="utf-8"))

    raise FileNotFoundError(f"Script introuvable : {script_id_or_path}")
