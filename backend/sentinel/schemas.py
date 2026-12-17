from datetime import datetime, timedelta, timezone
from enum import StrEnum
from ipaddress import ip_address
from typing import Literal
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class EventType(StrEnum):
    auth_failure = "auth_failure"
    auth_success = "auth_success"
    privilege_change = "privilege_change"
    process_start = "process_start"
    credential_access = "credential_access"
    service_create = "service_create"
    scheduled_task = "scheduled_task"
    remote_exec = "remote_exec"
    network_connection = "network_connection"
    dns_query = "dns_query"
    cloud_api = "cloud_api"
    persistence = "persistence"
    data_transfer = "data_transfer"
    exploitation_attempt = "exploitation_attempt"
    edr_alert = "edr_alert"
    network_alert = "network_alert"


class SensorHeartbeat(Strict):
    outbox_events: int | None = Field(default=None, ge=0, le=1_000_000)
    outbox_bytes: int | None = Field(default=None, ge=0, le=64 * 1024 * 1024)
    outbox_capacity_bytes: int | None = Field(default=None, ge=1, le=64 * 1024 * 1024)
    outbox_batches: int | None = Field(default=None, ge=0, le=100_000)
    outbox_error: Literal["spool_full", "spool_corrupt", "spool_error"] | None = None
    source_kind: Literal["suricata_eve"] | None = None
    source_status: Literal["healthy", "degraded"] | None = None
    source_records: int | None = Field(default=None, ge=0, le=1_000_000)
    source_events: int | None = Field(default=None, ge=0, le=1_000_000)
    source_unsupported: int | None = Field(default=None, ge=0, le=1_000_000)
    source_rejected: int | None = Field(default=None, ge=0, le=1_000_000)
    source_rotation_gap: bool | None = None
    source_error: (
        Literal[
            "source_unavailable",
            "cursor_error",
            "source_state_error",
            "rotation_gap",
            "records_rejected",
            "outbox_error",
        ]
        | None
    ) = None

    @model_validator(mode="after")
    def validate_outbox(self):
        counters = (self.outbox_events, self.outbox_bytes, self.outbox_capacity_bytes, self.outbox_batches)
        if any(value is not None for value in counters) and any(value is None for value in counters):
            raise ValueError("outbox counters must be reported together")
        if self.outbox_bytes is not None and self.outbox_bytes > self.outbox_capacity_bytes:
            raise ValueError("outbox bytes cannot exceed the configured capacity")
        source_fields = (
            self.source_status,
            self.source_records,
            self.source_events,
            self.source_unsupported,
            self.source_rejected,
            self.source_rotation_gap,
        )
        if self.source_kind is None and any(value is not None for value in (*source_fields, self.source_error)):
            raise ValueError("source health fields require a source kind")
        if self.source_kind is not None and any(value is None for value in source_fields):
            raise ValueError("source health counters and status must be reported together")
        return self


class NormalizedEvent(Strict):
    id: UUID = Field(default_factory=uuid4)
    timestamp: datetime
    source: Literal[
        "windows",
        "sysmon",
        "linux_audit",
        "linux_auth",
        "firewall",
        "dns",
        "entra",
        "cloudtrail",
        "edr",
        "siem",
        "simulation",
        "network",
    ]
    event_type: EventType
    host: str = Field(min_length=1, max_length=120, pattern=r"^[a-zA-Z0-9_.:@-]+$")
    user: str | None = Field(default=None, max_length=160)
    src_ip: str | None = None
    src_port: int | None = Field(default=None, ge=1, le=65535)
    dst_ip: str | None = None
    dst_port: int | None = Field(default=None, ge=1, le=65535)
    process: str | None = Field(default=None, max_length=300)
    parent_process: str | None = Field(default=None, max_length=300)
    command_line: str | None = Field(default=None, max_length=2000)
    domain: str | None = Field(default=None, max_length=253)
    bytes_observed: int | None = Field(default=None, ge=0, le=65535)
    observed_packets: int | None = Field(default=None, ge=1, le=1_000_000)
    bytes_observed_total: int | None = Field(default=None, ge=0, le=10**15)
    last_seen: datetime | None = None
    mac_address: str | None = Field(default=None, pattern=r"^(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$")
    bytes_sent: int | None = Field(default=None, ge=0, le=10**15)
    operation: str | None = Field(default=None, max_length=120)
    outcome: str | None = Field(default=None, max_length=40)
    service: str | None = Field(default=None, max_length=120)
    signature_id: int | None = Field(default=None, ge=1, le=4_294_967_295)
    signature: str | None = Field(default=None, max_length=512)
    signature_category: str | None = Field(default=None, max_length=160)
    network_severity: int | None = Field(default=None, ge=1, le=4)
    flow_id: str | None = Field(default=None, pattern=r"^[0-9]{1,20}$")

    @field_validator("timestamp")
    @classmethod
    def valid_time(cls, value):
        if value.tzinfo is None:
            raise ValueError("timestamp must include timezone")
        value = value.astimezone(timezone.utc)
        if value > datetime.now(timezone.utc) + timedelta(minutes=5):
            raise ValueError("timestamp is too far in the future")
        if value < datetime.now(timezone.utc) - timedelta(days=30):
            raise ValueError("online ingestion accepts up to 30 days of history")
        return value

    @field_validator("src_ip", "dst_ip")
    @classmethod
    def valid_ip(cls, value):
        return str(ip_address(value)) if value else value

    @model_validator(mode="after")
    def valid_flow_summary(self):
        if self.event_type == EventType.network_alert and self.source != "network":
            raise ValueError("network alerts must come from a network sensor")
        if any((self.signature_id, self.signature, self.signature_category, self.network_severity)) and (
            self.event_type != EventType.network_alert or self.source != "network"
        ):
            raise ValueError("network signature fields are valid only for network alerts")
        if self.flow_id is not None and self.source != "network":
            raise ValueError("flow IDs are valid only for network sensor events")
        summary = (self.observed_packets, self.bytes_observed_total, self.last_seen)
        if not any(value is not None for value in summary):
            return self
        if any(value is None for value in summary):
            raise ValueError("coalesced network observations require count, byte total and last-seen time")
        if self.source != "network" or self.event_type not in {EventType.network_connection, EventType.dns_query}:
            raise ValueError("coalesced observations are valid only for network flow events")
        if self.operation not in {"tcp_syn", "tls_client_hello", "udp_datagram", "icmp_echo", "dns_query"}:
            raise ValueError("coalesced observations require an approved network operation")
        if self.last_seen.tzinfo is None:
            raise ValueError("last-seen time must include timezone")
        self.last_seen = self.last_seen.astimezone(timezone.utc)
        if self.last_seen < self.timestamp or self.last_seen > self.timestamp + timedelta(seconds=5):
            raise ValueError("coalesced observation time must be within five seconds of the first observation")
        return self


class Batch(Strict):
    events: list[NormalizedEvent] = Field(min_length=1, max_length=500)


class Login(Strict):
    username: str = Field(min_length=1, max_length=160)
    password: str = Field(min_length=1, max_length=512)


class FirstAdminInput(Strict):
    organization_name: str = Field(min_length=2, max_length=120)
    username: str = Field(min_length=3, max_length=48, pattern=r"^[a-zA-Z0-9_.-]+$")
    password: str = Field(min_length=16, max_length=512)


class OrganizationNameInput(Strict):
    name: str = Field(min_length=2, max_length=120)


class AssetInput(Strict):
    id: str = Field(min_length=1, max_length=120, pattern=r"^[a-zA-Z0-9_.:@-]+$")
    kind: Literal["endpoint", "server", "network_sensor", "cloud", "identity", "ip", "account"] = "endpoint"
    criticality: Literal["standard", "high", "critical"] = "standard"
    authorized: bool = False
    protected: bool = False


class SensorInput(Strict):
    id: str = Field(min_length=1, max_length=80, pattern=r"^[a-zA-Z0-9_-]+$")
    asset_ids: list[str] = Field(min_length=1, max_length=100)


class SensorRotationInput(Strict):
    reason: Literal["suspected_compromise", "scheduled_rotation", "owner_change", "other"]
    confirmed: Literal[True]


class SensorPairingExchange(Strict):
    token: str = Field(min_length=40, max_length=100, pattern=r"^[A-Za-z0-9_-]+$")
    sensor_id: str = Field(min_length=1, max_length=80, pattern=r"^[a-zA-Z0-9_-]+$")
    asset_id: str = Field(min_length=1, max_length=120, pattern=r"^[a-zA-Z0-9_.:@-]+$")


class SensorPairingResponse(Strict):
    sensor_id: str = Field(min_length=1, max_length=80, pattern=r"^[a-zA-Z0-9_-]+$")
    asset_ids: list[str] = Field(min_length=1, max_length=100)
    secret: str = Field(min_length=32, max_length=256)


class LocalSensorStartInput(Strict):
    channels: list[
        Literal[
            "Security",
            "System",
            "Microsoft-Windows-Sysmon/Operational",
            "Microsoft-Windows-Windows Defender/Operational",
        ]
    ] = Field(default_factory=list, max_length=4)
    include_firewall_log: bool = False
    auto_start_on_login: bool = False
    confirmed_local_asset: Literal[True]

    @model_validator(mode="after")
    def selected_source(self):
        if len(self.channels) != len(set(self.channels)):
            raise ValueError("Choose each Windows event channel only once")
        if not self.channels and not self.include_firewall_log:
            raise ValueError("Choose an event channel or the existing firewall log")
        return self


class NetworkCaptureStartInput(Strict):
    sensor_id: str = Field(min_length=1, max_length=80, pattern=r"^[a-zA-Z0-9_-]+$")
    interface_id: Literal["all"]
    confirmed_authorized_network: Literal[True]
    auto_start_on_login: bool = False


class LocalCaptureEnrollInput(Strict):
    confirmed_local_asset: Literal[True]


class RuleUpdate(Strict):
    enabled: bool
    threshold: int | None = Field(default=None, ge=2, le=1000000)
    version: int = Field(ge=1)


class DefenderActionInput(Strict):
    action: Literal["quick_scan", "update_signatures"]


class LiveFirewallInput(Strict):
    enabled: bool
    reason: str = Field(min_length=10, max_length=500)
    confirmed: Literal[True]


class ExemptionInput(Strict):
    field: Literal["host", "src_ip", "user"]
    value: str = Field(min_length=1, max_length=160)
    reason: str = Field(min_length=10, max_length=500)
    starts_at: datetime
    expires_at: datetime

    @model_validator(mode="after")
    def window(self):
        if self.starts_at.tzinfo is None or self.expires_at.tzinfo is None:
            raise ValueError("Timezone required")
        if not self.starts_at < self.expires_at <= self.starts_at + timedelta(days=30):
            raise ValueError("Window must be positive and at most 30 days")
        return self


class ActionInput(Strict):
    incident_id: UUID
    action_type: Literal[
        "increase_monitoring",
        "retrieve_logs",
        "enrich_ip",
        "inspect_auth",
        "generate_report",
        "block_ip",
        "disable_account",
        "revoke_sessions",
        "quarantine_endpoint",
        "restrict_account",
        "isolate_network",
    ]
    target: str = Field(min_length=1, max_length=120)
    reason: str = Field(min_length=10, max_length=500)
    duration_minutes: int = Field(default=30, ge=1, le=240)


class FeedbackInput(Strict):
    verdict: Literal["confirmed", "benign", "needs_evidence"]
    note: str = Field(min_length=5, max_length=2000)


class StopInput(Strict):
    enabled: bool
    reason: str = Field(min_length=10, max_length=500)


class EvidenceRef(Strict):
    event_id: UUID
    timestamp: datetime


class Claim(Strict):
    statement: str = Field(min_length=1, max_length=800)
    evidence: list[EvidenceRef] = Field(min_length=1, max_length=20)


class InvestigationReport(Strict):
    summary: str = Field(min_length=1, max_length=1200)
    observations: list[Claim] = Field(max_length=20)
    inferences: list[Claim] = Field(max_length=20)
    hypotheses: list[str] = Field(max_length=10)
    benign_explanations: list[str] = Field(max_length=10)
    missing_evidence: list[str] = Field(max_length=10)
    next_steps: list[str] = Field(max_length=10)
    confidence: float = Field(ge=0, le=1)
    impact: Literal["unknown", "low", "moderate", "high", "critical"]
    attribution: Literal["undetermined"] = "undetermined"
