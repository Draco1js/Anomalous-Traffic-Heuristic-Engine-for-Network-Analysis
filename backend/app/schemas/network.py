from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal


InputKind = Literal["pcap", "live_zeek"]
JobStatus = Literal["queued", "running", "completed", "failed"]
Severity = Literal["low", "medium", "high", "critical"]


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
class FlowFeature:
    flow_id: str
    source_ip: str
    destination_ip: str
    protocol: str
    service: str
    duration: float
    origin_bytes: float
    response_bytes: float
    missed_bytes: float
    dns_query_count: int
    http_event_count: int
    weird_event_count: int
    unique_destination_ports: int
    connection_state: str


@dataclass(frozen=True)
class AnomalyResult:
    flow_id: str
    score: float
    threshold: float
    is_anomaly: bool
    severity: Severity
    reasons: tuple[str, ...]


@dataclass(frozen=True)
class LlmExplanation:
    provider: str
    model: str
    text: str
    used_fallback: bool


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
