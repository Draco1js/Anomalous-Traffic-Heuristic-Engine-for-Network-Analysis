from __future__ import annotations

import math
from collections import Counter
from typing import Any

from backend.app.schemas.network import (
    AlertExplanationContext,
    AnomalyResult,
    BaselineComparison,
    FlowFeature,
    HostWindowFeature,
    TrafficAssessment,
    ZeekFinding,
)


FAILED_CONNECTION_STATES = frozenset({"S0", "REJ", "RSTO", "RSTR", "RSTOS0"})
MAX_RELATED_FLOW_SAMPLE = 10


def build_alert_explanation_context(
    flow: FlowFeature,
    anomaly: AnomalyResult,
    *,
    flow_features: list[FlowFeature],
    host_window_features: list[HostWindowFeature],
    zeek_findings: tuple[ZeekFinding, ...],
    model: Any,
) -> AlertExplanationContext:
    host_window = _matching_host_window(anomaly, host_window_features)
    related_flows = _related_flows(anomaly, flow_features)
    if not related_flows:
        related_flows = [flow]

    timestamps = [item.timestamp for item in related_flows if math.isfinite(item.timestamp)]
    observed_span = max(timestamps) - min(timestamps) if len(timestamps) >= 2 else 0.0
    # Use a one-second floor so timestamp ties or very short captures do not
    # produce misleadingly enormous per-second rates.
    rate_denominator = max(observed_span, 1.0)
    connection_count = host_window.connection_count if host_window else len(related_flows)
    http_event_count = (
        host_window.http_event_count
        if host_window
        else sum(item.http_event_count for item in related_flows)
    )
    failed_count = (
        host_window.failed_connection_count
        if host_window
        else sum(item.connection_state in FAILED_CONNECTION_STATES for item in related_flows)
    )

    endpoint_counts = Counter((item.destination_ip, item.destination_port) for item in related_flows)
    dominant_endpoint, dominant_count = endpoint_counts.most_common(1)[0]
    dominant_ip, dominant_port = dominant_endpoint
    dominant_share = dominant_count / max(len(related_flows), 1)
    related_source_count = _related_source_count(
        flow_features,
        anomaly,
        dominant_ip,
        dominant_port,
    )

    context_summary: dict[str, Any] = {
        "window_seconds": _window_seconds(anomaly),
        "observed_span_seconds": round(observed_span, 4),
        "connection_count": connection_count,
        "connections_per_second": round(connection_count / rate_denominator, 2),
        "http_event_count": http_event_count,
        "http_events_per_second": round(http_event_count / rate_denominator, 2),
        "failed_connection_count": failed_count,
        "failed_connection_ratio": round(
            host_window.failed_connection_ratio
            if host_window
            else failed_count / max(connection_count, 1),
            4,
        ),
        "short_connection_ratio": round(host_window.short_connection_ratio, 4) if host_window else None,
        "zero_response_ratio": round(host_window.zero_response_ratio, 4) if host_window else None,
        "unique_destination_ip_count": (
            host_window.unique_destination_ip_count if host_window else len({item.destination_ip for item in related_flows})
        ),
        "unique_destination_port_count": (
            host_window.unique_destination_port_count
            if host_window
            else len({item.destination_port for item in related_flows})
        ),
        "dominant_destination_ip": dominant_ip,
        "dominant_destination_port": dominant_port,
        "dominant_destination_flow_count": dominant_count,
        "dominant_destination_share": round(dominant_share, 4),
        "sources_targeting_dominant_endpoint": related_source_count,
        "correlated_zeek_finding_count": 0,
        "anomaly_score": anomaly.score,
        "anomaly_threshold": anomaly.threshold,
        "score_is_probability": False,
    }

    correlated_findings = _correlated_findings(anomaly, zeek_findings)
    context_summary["correlated_zeek_finding_count"] = len(correlated_findings)
    comparisons = _baseline_comparisons(host_window, model)
    assessment = _assess_traffic(
        flow,
        anomaly,
        host_window,
        context_summary,
    )
    return AlertExplanationContext(
        flow=flow,
        anomaly=anomaly,
        host_window=host_window,
        related_flow_sample=_sample_related_flows(flow, related_flows),
        correlated_findings=correlated_findings,
        baseline_comparisons=comparisons,
        assessment=assessment,
        context_summary=context_summary,
    )


def minimal_alert_explanation_context(flow: FlowFeature, anomaly: AnomalyResult) -> AlertExplanationContext:
    context_summary = {
        "window_seconds": _window_seconds(anomaly),
        "connection_count": 1,
        "http_event_count": flow.http_event_count,
        "failed_connection_count": int(flow.connection_state in FAILED_CONNECTION_STATES),
        "dominant_destination_ip": flow.destination_ip,
        "dominant_destination_port": flow.destination_port,
        "sources_targeting_dominant_endpoint": 1,
        "anomaly_score": anomaly.score,
        "anomaly_threshold": anomaly.threshold,
        "score_is_probability": False,
    }
    assessment = _assess_traffic(flow, anomaly, None, context_summary)
    return AlertExplanationContext(
        flow=flow,
        anomaly=anomaly,
        related_flow_sample=(flow,),
        assessment=assessment,
        context_summary=context_summary,
    )


def _matching_host_window(
    anomaly: AnomalyResult,
    host_window_features: list[HostWindowFeature],
) -> HostWindowFeature | None:
    return next(
        (
            feature
            for feature in host_window_features
            if feature.source_ip == anomaly.source_ip
            and feature.window_start == anomaly.window_start
            and feature.window_end == anomaly.window_end
        ),
        None,
    )


def _related_flows(anomaly: AnomalyResult, flow_features: list[FlowFeature]) -> list[FlowFeature]:
    if anomaly.source_ip is None:
        return []
    return [
        flow
        for flow in flow_features
        if flow.source_ip == anomaly.source_ip
        and (
            anomaly.window_start is None
            or anomaly.window_end is None
            or anomaly.window_start <= flow.timestamp < anomaly.window_end
        )
    ]


def _window_seconds(anomaly: AnomalyResult) -> float | None:
    if anomaly.window_start is None or anomaly.window_end is None:
        return None
    return max(0.0, anomaly.window_end - anomaly.window_start)


def _related_source_count(
    flow_features: list[FlowFeature],
    anomaly: AnomalyResult,
    destination_ip: str,
    destination_port: int,
) -> int:
    source_counts = Counter(
        flow.source_ip
        for flow in flow_features
        if flow.destination_ip == destination_ip
        and flow.destination_port == destination_port
        and (
            anomaly.window_start is None
            or anomaly.window_end is None
            or anomaly.window_start <= flow.timestamp < anomaly.window_end
        )
    )
    # A stray connection from another source is not evidence of distribution.
    active_sources = sum(count >= 5 for count in source_counts.values())
    return max(active_sources, 1)


def _correlated_findings(
    anomaly: AnomalyResult,
    findings: tuple[ZeekFinding, ...],
) -> tuple[ZeekFinding, ...]:
    correlated: list[ZeekFinding] = []
    for finding in findings:
        timestamp_matches = (
            finding.timestamp is None
            or anomaly.window_start is None
            or anomaly.window_end is None
            or anomaly.window_start <= finding.timestamp < anomaly.window_end
        )
        fields = finding.record.fields
        source = fields.get("id.orig_h")
        source_matches = anomaly.source_ip is None or source in (None, anomaly.source_ip)
        if timestamp_matches and source_matches:
            correlated.append(finding)
    return tuple(correlated[:10])


def _sample_related_flows(
    representative: FlowFeature,
    related_flows: list[FlowFeature],
) -> tuple[FlowFeature, ...]:
    priorities = sorted(
        related_flows,
        key=lambda item: (
            item.flow_id != representative.flow_id,
            item.connection_state not in FAILED_CONNECTION_STATES,
            -item.weird_event_count,
            -item.http_event_count,
            -(item.total_bytes),
        ),
    )
    sample: list[FlowFeature] = []
    seen: set[str] = set()
    for item in priorities:
        if item.flow_id in seen:
            continue
        sample.append(item)
        seen.add(item.flow_id)
        if len(sample) >= MAX_RELATED_FLOW_SAMPLE:
            break
    return tuple(sample)


def _baseline_comparisons(
    host_window: HostWindowFeature | None,
    model: Any,
) -> tuple[BaselineComparison, ...]:
    if host_window is None:
        return ()
    stats = getattr(model, "feature_stats", None)
    selector_state = getattr(model, "selector_state", None)
    if not isinstance(stats, dict) or selector_state is None:
        return ()

    payload = host_window.model_dump()
    log1p_features = set(getattr(selector_state, "log1p_features", []))
    comparisons: list[BaselineComparison] = []
    for feature, feature_stats in stats.items():
        if feature not in payload or not isinstance(feature_stats, dict) or "p95" not in feature_stats:
            continue
        observed = _finite_number(payload[feature])
        baseline_p95 = _finite_number(feature_stats["p95"])
        if feature in log1p_features:
            baseline_p95 = math.expm1(max(baseline_p95, 0.0))
        if observed <= baseline_p95:
            continue
        multiple = observed / baseline_p95 if baseline_p95 > 0 else None
        comparisons.append(
            BaselineComparison(
                feature=feature,
                observed=round(observed, 4),
                baseline_p95=round(baseline_p95, 4),
                multiple=round(multiple, 2) if multiple is not None else None,
            )
        )
    comparisons.sort(
        key=lambda item: (
            item.multiple is not None,
            item.multiple or item.observed,
        ),
        reverse=True,
    )
    return tuple(comparisons[:8])


def _finite_number(value: Any) -> float:
    try:
        parsed = float(value)
    except (TypeError, ValueError):
        return 0.0
    return parsed if math.isfinite(parsed) else 0.0


def _assess_traffic(
    flow: FlowFeature,
    anomaly: AnomalyResult,
    host_window: HostWindowFeature | None,
    metrics: dict[str, Any],
) -> TrafficAssessment:
    reasons = " ".join(anomaly.reasons).lower()
    connection_count = int(metrics.get("connection_count") or 0)
    http_event_count = int(metrics.get("http_event_count") or 0)
    connection_rate = float(metrics.get("connections_per_second") or 0.0)
    http_rate = float(metrics.get("http_events_per_second") or 0.0)
    failed_count = int(metrics.get("failed_connection_count") or 0)
    unique_ports = int(metrics.get("unique_destination_port_count") or 0)
    dominant_share = float(metrics.get("dominant_destination_share") or 1.0)
    source_count = int(metrics.get("sources_targeting_dominant_endpoint") or 1)

    common_limitations = (
        "The anomaly score measures distance from the trained baseline; it is not a malicious probability.",
        "Network telemetry alone does not establish operator intent or confirmed compromise.",
    )

    if "brute-force" in reasons or "credential-guessing" in reasons:
        return TrafficAssessment(
            category="possible credential-guessing burst",
            summary="Repeated short connections to an authentication service are consistent with credential probing.",
            supporting_evidence=tuple(anomaly.reasons),
            benign_alternatives=("An authorized authentication test or service health check can create a similar pattern.",),
            limitations=common_limitations,
        )

    failed_ratio = host_window.failed_connection_ratio if host_window else failed_count / max(connection_count, 1)
    if unique_ports >= 20 and failed_ratio >= 0.5:
        return TrafficAssessment(
            category="possible TCP port scan",
            summary=(
                f"{connection_count} connection attempts covered {unique_ports} destination ports, "
                f"with {failed_count} failed attempts."
            ),
            supporting_evidence=(
                f"{unique_ports} unique destination ports were contacted in one analysis window.",
                f"{failed_count} of {connection_count} connection attempts were classified as failed.",
                f"Observed connection rate was approximately {connection_rate:.2f} per second.",
            ),
            benign_alternatives=("Authorized vulnerability scanning or service inventory can produce the same pattern.",),
            limitations=common_limitations,
        )

    http_like = flow.service.lower() == "http" or http_event_count > 0
    if http_like and http_event_count >= 50 and dominant_share >= 0.8 and http_rate >= 5:
        distributed = source_count >= 3
        category = "possible distributed HTTP DoS" if distributed else "possible single-source HTTP DoS"
        limitations = list(common_limitations)
        if not distributed:
            limitations.append(
                "Only one source IP targeted the dominant endpoint, so this evidence does not establish DDoS."
            )
        return TrafficAssessment(
            category=category,
            summary=(
                f"{http_event_count} HTTP events and {connection_count} connections were concentrated on "
                f"{metrics.get('dominant_destination_ip')}:{metrics.get('dominant_destination_port')} "
                f"at approximately {http_rate:.2f} HTTP events per second."
            ),
            supporting_evidence=(
                f"{http_event_count} HTTP events occurred during {metrics.get('observed_span_seconds')} observed seconds.",
                f"{failed_count} connection attempts failed.",
                f"{dominant_share * 100:.1f}% of related flows targeted the same endpoint.",
                f"{source_count} source IP(s) targeted the dominant endpoint.",
            ),
            benign_alternatives=(
                "Authorized load testing, stress testing, or a sudden legitimate client burst can produce this pattern.",
                "A proxy or NAT gateway can make multiple legitimate clients appear as one source IP.",
            ),
            limitations=tuple(limitations),
        )

    if flow.dns_query_count > 0 or "dns" in reasons:
        return TrafficAssessment(
            category="unusual DNS behavior",
            summary="DNS activity exceeded the trained source-host baseline and should be compared with expected discovery traffic.",
            supporting_evidence=tuple(anomaly.reasons),
            benign_alternatives=("Multicast DNS, service discovery, and resolver retries commonly create DNS bursts.",),
            limitations=common_limitations,
        )

    if flow.outbound_inbound_ratio > 10 and flow.origin_bytes > 1_000_000:
        return TrafficAssessment(
            category="large outbound transfer",
            summary=(
                f"The representative flow sent {flow.origin_bytes:g} bytes with an outbound/inbound ratio "
                f"of {flow.outbound_inbound_ratio:g}."
            ),
            supporting_evidence=tuple(anomaly.reasons),
            benign_alternatives=("Authorized backup, replication, or bulk export traffic can produce this pattern.",),
            limitations=common_limitations,
        )

    if failed_count > 0 or flow.connection_state in FAILED_CONNECTION_STATES:
        return TrafficAssessment(
            category="connection failure pattern",
            summary=f"The window contained {failed_count} failed connection attempts and exceeded the trained baseline.",
            supporting_evidence=tuple(anomaly.reasons),
            benign_alternatives=("Unavailable services, firewall policy, or ordinary client retries can cause failures.",),
            limitations=common_limitations,
        )

    if flow.weird_event_count or "weird" in reasons:
        return TrafficAssessment(
            category="protocol irregularity",
            summary="Zeek protocol irregularities coincided with a model anomaly.",
            supporting_evidence=tuple(anomaly.reasons),
            benign_alternatives=("Packet loss, capture truncation, or unusual but valid implementations can trigger irregularities.",),
            limitations=common_limitations,
        )

    return TrafficAssessment(
        category="behavioral outlier",
        summary="The source-host window crossed the trained anomaly threshold without matching a more specific traffic pattern.",
        supporting_evidence=tuple(anomaly.reasons),
        benign_alternatives=("A legitimate workload change can fall outside the historical training baseline.",),
        limitations=common_limitations,
    )
