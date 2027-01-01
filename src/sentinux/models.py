"""Core zero-dependency data models for Sentinux (Python 3.11+ stdlib dataclasses)."""

from __future__ import annotations

import json
import types
from dataclasses import dataclass, field, fields, is_dataclass
from datetime import UTC, datetime
from enum import Enum, StrEnum
from typing import Any, Self, Union, get_args, get_origin, get_type_hints
from uuid import uuid4


def _serialize_value(value: Any) -> Any:
    if isinstance(value, Enum):
        return value.value
    if is_dataclass(value):
        return {f.name: _serialize_value(getattr(value, f.name)) for f in fields(value)}
    if isinstance(value, list):
        return [_serialize_value(v) for v in value]
    if isinstance(value, dict):
        return {str(k): _serialize_value(v) for k, v in value.items()}
    return value


def _coerce_value(value: Any, annotation: Any) -> Any:
    if value is None:
        return None
    if annotation is Any or annotation is None:
        return value

    origin = get_origin(annotation)
    args = get_args(annotation)

    # Handle Optional[T] / T | None
    if origin in (Union, types.UnionType):
        non_none = [a for a in args if a is not type(None)]
        if len(non_none) == 1:
            return _coerce_value(value, non_none[0])
        for candidate in non_none:
            try:
                return _coerce_value(value, candidate)
            except Exception:
                continue
        return value

    if origin is list and isinstance(value, list):
        item_type = args[0] if args else Any
        return [_coerce_value(item, item_type) for item in value]

    if origin is dict and isinstance(value, dict):
        val_type = args[1] if len(args) >= 2 else Any
        return {str(k): _coerce_value(v, val_type) for k, v in value.items()}

    if isinstance(annotation, type):
        if issubclass(annotation, Enum):
            if isinstance(value, annotation):
                return value
            return annotation(value)
        if issubclass(annotation, SerializableModel) and isinstance(value, dict):
            return annotation.model_validate(value)
        if annotation is int and not isinstance(value, bool):
            return int(value)
        if annotation is float and not isinstance(value, bool):
            return float(value)
        if annotation is bool:
            return bool(value)
        if annotation is str:
            return str(value)

    return value


@dataclass
class SerializableModel:
    """Lightweight stdlib dataclass base providing Pydantic-compatible JSON serialization."""

    def model_dump(self) -> dict[str, Any]:
        return _serialize_value(self)

    def model_dump_json(self, *, indent: int | None = None) -> str:
        return json.dumps(self.model_dump(), ensure_ascii=False, indent=indent)

    @classmethod
    def model_validate(cls, data: dict[str, Any]) -> Self:
        if isinstance(data, cls):
            return data
        if not isinstance(data, dict):
            raise TypeError(f"Expected dict for {cls.__name__}, got {type(data).__name__}")
        hints = get_type_hints(cls)
        valid_names = {f.name for f in fields(cls)}
        kwargs: dict[str, Any] = {}
        for key, raw_val in data.items():
            if key in valid_names:
                kwargs[key] = _coerce_value(raw_val, hints.get(key, Any))
        return cls(**kwargs)

    @classmethod
    def model_validate_json(cls, raw: str | bytes) -> Self:
        return cls.model_validate(json.loads(raw))


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"
    KNOWN = "known"


class RiskLevel(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class DistroFamily(StrEnum):
    UBUNTU = "ubuntu"
    DEBIAN = "debian"
    FEDORA = "fedora"
    UNKNOWN = "unknown"


class TargetMode(StrEnum):
    LOCAL = "local"
    SSH = "ssh"


class AIProviderType(StrEnum):
    OLLAMA = "ollama"
    OPENAI = "openai"
    ANTHROPIC = "anthropic"
    GEMINI = "gemini"
    MISTRAL = "mistral"
    OPENROUTER = "openrouter"
    CUSTOM = "custom"
    NONE = "none"


@dataclass
class TargetConfig(SerializableModel):
    mode: TargetMode = TargetMode.LOCAL
    host: str = "localhost"
    port: int = 22
    username: str | None = None
    password: str | None = None
    key_path: str | None = None
    use_sudo: bool = False
    sudo_password: str | None = None
    connect_timeout: int = 15

    @property
    def label(self) -> str:
        if self.mode == TargetMode.LOCAL:
            return "local"
        user = f"{self.username}@" if self.username else ""
        return f"ssh://{user}{self.host}:{self.port}"


@dataclass
class AIConfig(SerializableModel):
    provider: AIProviderType = AIProviderType.NONE
    model: str = ""
    base_url: str = ""
    api_key: str = ""
    auth_header_name: str = "Authorization"
    auth_scheme: str = "Bearer"
    extra_headers: dict[str, str] = field(default_factory=dict)
    privacy_scrub: bool = True
    strict_cloud_mode: bool = True
    language: str = "fr"
    temperature: float = 0.2
    timeout_seconds: int = 90

    @property
    def is_local(self) -> bool:
        if self.provider == AIProviderType.OLLAMA:
            return True
        if self.provider == AIProviderType.CUSTOM and self.base_url:
            lowered = self.base_url.lower()
            return any(
                h in lowered for h in ("127.0.0.1", "localhost", "::1", "host.docker.internal")
            )
        return False


@dataclass
class OSInfo(SerializableModel):
    distro_id: str = "unknown"
    distro_name: str = "Unknown Linux"
    version: str = ""
    family: DistroFamily = DistroFamily.UNKNOWN
    kernel: str = ""
    arch: str = ""
    hostname: str = ""
    package_manager: str = "unknown"
    firewall_tool: str = "none"
    mac_system: str = "none"
    is_root: bool = False
    has_sudo: bool = False


@dataclass
class RemediationAction(SerializableModel):
    id: str
    title: str
    description: str
    commands: list[str] = field(default_factory=list)
    files_affected: list[str] = field(default_factory=list)
    risk_level: RiskLevel = RiskLevel.MEDIUM
    requires_root: bool = True
    crash_warning: str = (
        "Cette modification agit sur la configuration système et peut interrompre un service "
        "ou déstabiliser la machine si elle est incompatible avec votre environnement."
    )
    rollback_hint: str = ""
    dead_man_switch: bool = False
    source: str = "deterministic"


@dataclass
class Finding(SerializableModel):
    id: str
    category: str
    severity: Severity
    title: str
    summary: str
    original_severity: Severity | None = None
    is_known: bool = False
    known_reason: str = ""
    known_at: str | None = None
    evidence: str = ""
    explanation: str = ""
    recommendation: str = ""
    cve_ids: list[str] = field(default_factory=list)
    remediation: RemediationAction | None = None
    ai_explanation: str | None = None
    ai_remediation: RemediationAction | None = None
    checked: bool = False


@dataclass
class KnownFindingRule(SerializableModel):
    finding_id: str
    title: str
    target_label: str = "local"  # specific target_label or "*" for all targets
    category: str = ""
    original_severity: Severity = Severity.INFO
    reason: str = ""
    acknowledged_at: str = field(default_factory=lambda: datetime.now(UTC).isoformat())
    acknowledged_by: str = ""
    report_id: str = ""


@dataclass
class KnownFindingHistoryEvent(SerializableModel):
    action: str  # acknowledged | reset
    finding_id: str
    event_id: str = field(default_factory=lambda: f"evt-{uuid4().hex[:10]}")
    timestamp: str = field(default_factory=lambda: datetime.now(UTC).isoformat())
    target_label: str = "local"
    title: str = ""
    original_severity: Severity = Severity.INFO
    reason: str = ""
    actor: str = ""
    report_id: str = ""


@dataclass
class KnownFindingsStore(SerializableModel):
    active: list[KnownFindingRule] = field(default_factory=list)
    history: list[KnownFindingHistoryEvent] = field(default_factory=list)


@dataclass
class ListeningSocket(SerializableModel):
    protocol: str
    local_address: str
    local_port: int
    exposed_externally: bool = False
    pid: int | None = None
    process_name: str = "unknown"
    exe_path: str = ""


@dataclass
class NetworkConnection(SerializableModel):
    local_address: str
    local_port: int
    remote_address: str
    remote_port: int
    direction: str = "outbound"  # inbound | outbound
    protocol: str = "tcp"
    remote_hostname: str = ""
    state: str = "ESTAB"
    pid: int | None = None
    process_name: str = "unknown"
    exe_path: str = ""
    is_private_ip: bool = False
    is_encrypted_protocol: bool = False
    suspicious_reason: str | None = None


@dataclass
class SensitiveLeakAlert(SerializableModel):
    protocol: str
    source: str
    destination: str
    leak_type: str
    redacted_sample: str
    description: str
    id: str = field(default_factory=lambda: f"leak-{uuid4().hex[:8]}")
    direction: str = "outbound"
    process_name: str = "unknown"
    severity: Severity = Severity.HIGH


@dataclass
class NetworkAuditResult(SerializableModel):
    listening_sockets: list[ListeningSocket] = field(default_factory=list)
    connections: list[NetworkConnection] = field(default_factory=list)
    dns_servers: list[str] = field(default_factory=list)
    dns_queries_observed: list[str] = field(default_factory=list)
    leak_alerts: list[SensitiveLeakAlert] = field(default_factory=list)
    capture_mode: str = "socket_only"
    capture_duration_seconds: int = 0
    notes: list[str] = field(default_factory=list)


@dataclass
class PackageVulnerability(SerializableModel):
    package_name: str
    installed_version: str
    cve_id: str
    fixed_version: str = ""
    severity: Severity = Severity.MEDIUM
    summary: str = ""
    fix_available: bool | None = None


@dataclass
class AISummary(SerializableModel):
    provider_used: str
    model_used: str
    scrubbed: bool = True
    strict_cloud_mode: bool = True
    redactions_count: int = 0
    redactions_by_category: dict[str, int] = field(default_factory=dict)
    sent_payload_preview: str = ""
    executive_summary: str = ""
    top_priorities: list[str] = field(default_factory=list)
    network_assessment: str = ""
    raw_error: str | None = None


@dataclass
class DiskInfo(SerializableModel):
    name: str
    model: str = ""
    disk_type: str = "Inconnu"
    transport: str = ""
    size_gb: float = 0.0
    encrypted_luks: bool = False
    mountpoints: list[str] = field(default_factory=list)


@dataclass
class MountUsage(SerializableModel):
    filesystem: str
    mountpoint: str
    fstype: str = ""
    size_gb: float = 0.0
    used_gb: float = 0.0
    avail_gb: float = 0.0
    used_percent: float = 0.0


@dataclass
class RamModuleInfo(SerializableModel):
    locator: str
    size_gb: float = 0.0
    memory_type: str = ""
    speed_mts: str = ""
    form_factor: str = ""
    manufacturer: str = ""


@dataclass
class NetworkInterfaceInfo(SerializableModel):
    name: str
    kind: str = "Autre"
    state: str = "UNKNOWN"
    speed_mbps: str = ""
    ipv4: str = ""


@dataclass
class BatteryInfo(SerializableModel):
    name: str
    status: str = "Unknown"
    capacity_percent: int = 0
    health_percent: float | None = None
    cycle_count: int | None = None
    manufacturer: str = ""
    model_name: str = ""


@dataclass
class HardwareInfo(SerializableModel):
    hostname: str = ""
    os_name: str = ""
    kernel: str = ""
    arch: str = ""
    desktop_env: str = ""
    display_server: str = ""
    uptime_human: str = ""
    load_avg: str = ""
    system_time: str = ""
    # Machine & BIOS / UEFI / Security hardware
    vendor: str = ""
    model_name: str = ""
    product_version: str = ""
    board_vendor: str = ""
    board_name: str = ""
    chassis_type: str = ""
    bios_vendor: str = ""
    bios_version: str = ""
    bios_date: str = ""
    boot_mode: str = "Inconnu"
    secure_boot: str = "Inconnu"
    tpm_version: str = "Non détecté"
    # CPU
    cpu_model: str = ""
    cpu_vendor: str = ""
    cpu_cores: int = 0
    cpu_threads: int = 0
    cpu_cur_mhz: float | None = None
    cpu_min_mhz: float | None = None
    cpu_max_mhz: float | None = None
    cpu_cache_l1: str = ""
    cpu_cache_l2: str = ""
    cpu_cache_l3: str = ""
    cpu_virtualization: str = ""
    cpu_temp_c: float | None = None
    # RAM & Swap
    ram_total_gb: float = 0.0
    ram_used_gb: float = 0.0
    ram_available_gb: float = 0.0
    ram_percent: float = 0.0
    swap_total_gb: float = 0.0
    swap_used_gb: float = 0.0
    ram_type: str = ""
    ram_speed: str = ""
    ram_modules: list[RamModuleInfo] = field(default_factory=list)
    ram_details_note: str = ""
    # Storage, GPU, Network hardware & Battery
    disks: list[DiskInfo] = field(default_factory=list)
    mounts: list[MountUsage] = field(default_factory=list)
    gpus: list[str] = field(default_factory=list)
    network_interfaces: list[NetworkInterfaceInfo] = field(default_factory=list)
    batteries: list[BatteryInfo] = field(default_factory=list)


@dataclass
class AuditDiff(SerializableModel):
    """Comparison summary between the current audit report and a previous baseline report."""

    previous_report_id: str
    previous_created_at: str = ""
    previous_score: int = 100
    previous_grade: str = "A"
    score_delta: int = 0
    new_findings: list[str] = field(default_factory=list)
    new_finding_titles: list[str] = field(default_factory=list)
    resolved_findings: list[str] = field(default_factory=list)
    resolved_finding_titles: list[str] = field(default_factory=list)
    severity_escalations: list[str] = field(default_factory=list)
    new_exposed_ports: list[str] = field(default_factory=list)
    closed_exposed_ports: list[str] = field(default_factory=list)
    new_cves: list[str] = field(default_factory=list)
    resolved_cves: list[str] = field(default_factory=list)
    new_leak_alerts: int = 0
    has_regressions: bool = False


@dataclass
class ScheduleConfig(SerializableModel):
    """Persistent lightweight background monitoring configuration (systemd --user timer)."""

    enabled: bool = False
    cadence: str = "daily"  # hourly | daily | weekly | custom OnCalendar
    notify_desktop: bool = True
    notify_only_regressions: bool = True
    tray_icon: bool = True
    include_containers: bool = True
    include_hygiene: bool = True
    include_network: bool = True
    include_cve: bool = True
    last_run_at: str | None = None
    last_status: str = ""
    last_report_id: str | None = None


@dataclass
class CommandLogEntry(SerializableModel):
    """Single executed probe/command recorded for audit transparency (zero secrets stored)."""

    index: int = 0
    phase: str = ""
    kind: str = "command"  # command | read_file | file_exists | api
    command: str = ""
    use_sudo: bool = False
    returncode: int = 0
    duration_ms: int = 0
    output_lines: int = 0
    status: str = "ok"  # ok | empty | denied | error | timeout
    note: str = ""
    timestamp: str = field(default_factory=lambda: datetime.now(UTC).isoformat())


@dataclass
class AuditOptions(SerializableModel):
    include_packages: bool = True
    include_cve_lookup: bool = True
    include_hardening: bool = True
    include_containers: bool = True
    include_hygiene: bool = True
    include_network: bool = True
    deep_scan: bool = False
    network_capture_seconds: int = 0
    ask_ai: bool = True
    risk_acknowledged: bool = False


@dataclass
class AuditReport(SerializableModel):
    report_id: str = field(default_factory=lambda: uuid4().hex[:12])
    created_at: str = field(default_factory=lambda: datetime.now(UTC).isoformat())
    target_label: str = "local"
    target_mode: TargetMode = TargetMode.LOCAL
    os_info: OSInfo = field(default_factory=OSInfo)
    hardware: HardwareInfo | None = None
    security_score: int = 100
    risk_grade: str = "A"
    risk_acknowledged: bool = False
    deep_scan: bool = False
    scan_duration_seconds: float = 0.0
    warnings: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    vulnerabilities: list[PackageVulnerability] = field(default_factory=list)
    network: NetworkAuditResult | None = None
    diff: AuditDiff | None = None
    ai_summary: AISummary | None = None
    command_log: list[CommandLogEntry] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class GeneratedScriptItem(SerializableModel):
    finding_id: str
    title: str
    severity: str = "medium"
    risk_level: RiskLevel = RiskLevel.MEDIUM
    source: str = "deterministic"  # ai | deterministic | manual
    status: str = "ready"  # ready | blocked | manual_only
    description: str = ""
    commands: list[str] = field(default_factory=list)
    files_affected: list[str] = field(default_factory=list)
    crash_warning: str = ""
    rollback_hint: str = ""
    note: str = ""


@dataclass
class GeneratedScriptRecord(SerializableModel):
    script_id: str = field(default_factory=lambda: f"script-{uuid4().hex[:10]}")
    report_id: str = ""
    created_at: str = field(default_factory=lambda: datetime.now(UTC).isoformat())
    target_label: str = "local"
    distro_name: str = ""
    ai_provider: str = "none"
    script_path: str = ""
    script_content: str = ""
    items: list[GeneratedScriptItem] = field(default_factory=list)
