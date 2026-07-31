from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict


InputKind = Literal["pcap", "live_zeek"]
JobStatus = Literal["queued", "running", "completed", "failed"]
Severity = Literal["low", "medium", "high", "critical"]
FindingSeverity = Literal["informational", "warning"]
LiveMonitorStatus = Literal["running", "stopping", "stopped", "failed"]


@dataclass(frozen=True)
class NetworkInput:
    """Source-agnostic description of traffic that can be analyzed."""

    kind: InputKind
    location: Path | str
    display_name: str
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class ZeekRecord:
    log_type: str
    fields: dict[str, Any]


@dataclass(frozen=True)
class ZeekFinding:
    log_type: str
    name: str
    source: str
    timestamp: float | None
    uid: str | None
    notice: bool
    severity: FindingSeverity
    record: ZeekRecord


@dataclass(frozen=True)
class FlowFeature:
    flow_id: str
    timestamp: float
    source_ip: str
    destination_ip: str
    source_port: int
    destination_port: int
    protocol: str
    service: str
    connection_state: str
    duration: float
    origin_bytes: float
    response_bytes: float
    total_bytes: float
    outbound_inbound_ratio: float
    missed_bytes: float
    origin_packets: float
    response_packets: float
    total_packets: float
    dns_query_count: int
    http_event_count: int
    weird_event_count: int


class HostWindowFeature(BaseModel):
    model_config = ConfigDict(frozen=True)

    run_id: str | None = None
    window_start: float
    window_end: float
    source_ip: str

    connection_count: int
    unique_destination_ip_count: int
    unique_destination_port_count: int
    unique_service_count: int

    failed_connection_count: int
    failed_connection_ratio: float
    rejected_connection_ratio: float
    short_connection_ratio: float
    zero_response_ratio: float

    total_origin_bytes: float
    total_response_bytes: float
    total_bytes: float
    outbound_inbound_byte_ratio: float

    mean_connection_duration: float
    maximum_connection_duration: float

    mean_interarrival_time: float
    interarrival_coefficient_of_variation: float

    dns_query_count: int
    unique_dns_query_count: int
    nxdomain_ratio: float
    mean_dns_query_length: float
    maximum_dns_query_length: int
    mean_dns_query_entropy: float
    maximum_dns_query_entropy: float
    txt_query_ratio: float
    dns_to_connection_ratio: float

    http_event_count: int
    weird_event_count: int


@dataclass(frozen=True)
class AnomalyResult:
    flow_id: str
    score: float
    threshold: float
    is_anomaly: bool
    severity: Severity
    reasons: tuple[str, ...]
    run_id: str | None = None
    window_start: float | None = None
    window_end: float | None = None
    source_ip: str | None = None


@dataclass(frozen=True)
class BaselineComparison:
    feature: str
    observed: float
    baseline_p95: float
    multiple: float | None = None


@dataclass(frozen=True)
class TrafficAssessment:
    category: str
    summary: str
    supporting_evidence: tuple[str, ...] = ()
    benign_alternatives: tuple[str, ...] = ()
    limitations: tuple[str, ...] = ()


@dataclass(frozen=True)
class AlertExplanationContext:
    flow: FlowFeature
    anomaly: AnomalyResult
    host_window: HostWindowFeature | None = None
    related_flow_sample: tuple[FlowFeature, ...] = ()
    correlated_findings: tuple[ZeekFinding, ...] = ()
    baseline_comparisons: tuple[BaselineComparison, ...] = ()
    assessment: TrafficAssessment | None = None
    context_summary: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class LlmExplanation:
    provider: str
    model: str
    text: str
    used_fallback: bool
    category: str = "unknown"
    summary: str = ""
    evidence: tuple[str, ...] = ()
    recommended_actions: tuple[str, ...] = ()
    protocol_context: tuple[str, ...] = ()
    benign_alternatives: tuple[str, ...] = ()
    limitations: tuple[str, ...] = ()
    context_summary: dict[str, Any] = field(default_factory=dict)
    failure_reason: str | None = None


@dataclass(frozen=True)
class Alert:
    flow: FlowFeature
    anomaly: AnomalyResult
    explanation: LlmExplanation | None = None


@dataclass(frozen=True)
class AnalysisReport:
    input: NetworkInput
    total_records: int
    total_flows: int
    alerts: tuple[Alert, ...]
    zeek_logs: tuple[str, ...] = ()
    zeek_records: tuple[ZeekRecord, ...] = ()
    zeek_findings: tuple[ZeekFinding, ...] = ()
    flow_features: tuple[FlowFeature, ...] = ()
    host_window_features: tuple[HostWindowFeature, ...] = ()
