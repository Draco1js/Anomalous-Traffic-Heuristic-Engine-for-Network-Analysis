from __future__ import annotations

import math
import statistics
from collections import defaultdict
from typing import Any

from backend.app.schemas.network import FlowFeature, HostWindowFeature, ZeekRecord

FAILED_CONNECTION_STATES = {
    "S0",
    "REJ",
    "RSTO",
    "RSTR",
    "RSTOS0",
}
REJECTED_CONNECTION_STATES = {"REJ"}
SHORT_CONNECTION_MAX_DURATION = 1.0


def _number(value: Any, *, minimum: float | None = 0.0) -> float:
    if value in (None, "-", ""):
        return 0.0
    try:
        parsed = float(value)
    except (TypeError, ValueError):
        return 0.0
    if not math.isfinite(parsed):
        return 0.0
    if minimum is not None and parsed < minimum:
        return minimum
    return parsed


def _integer(value: Any, *, minimum: int | None = 0) -> int:
    parsed = int(_number(value, minimum=float(minimum) if minimum is not None else None))
    if minimum is not None and parsed < minimum:
        return minimum
    return parsed


def _text(value: Any, default: str = "unknown") -> str:
    if value in (None, "-", ""):
        return default
    return str(value)


def _timestamp(record: ZeekRecord) -> float | None:
    if "ts" not in record.fields:
        return None
    value = record.fields.get("ts")
    try:
        parsed = float(value)
    except (TypeError, ValueError):
        return None
    return parsed if math.isfinite(parsed) else None


def _safe_ratio(numerator: float, denominator: float) -> float:
    if denominator <= 0:
        return 0.0
    ratio = numerator / denominator
    return ratio if math.isfinite(ratio) else 0.0


def _flow_id(record: ZeekRecord) -> str:
    fields = record.fields
    if fields.get("uid"):
        return str(fields["uid"])
    return "|".join(
        [
            _text(fields.get("ts"), "0"),
            _text(fields.get("id.orig_h")),
            _text(fields.get("id.resp_h")),
            _text(fields.get("id.orig_p"), "0"),
            _text(fields.get("id.resp_p"), "0"),
            _text(fields.get("proto")),
        ]
    )


def build_flow_features(records: list[ZeekRecord]) -> list[FlowFeature]:
    dns_counts: dict[str, int] = defaultdict(int)
    http_counts: dict[str, int] = defaultdict(int)
    weird_counts: dict[str, int] = defaultdict(int)

    for record in records:
        flow_id = _flow_id(record)
        if record.log_type == "dns":
            dns_counts[flow_id] += 1
        elif record.log_type == "http":
            http_counts[flow_id] += 1
        elif record.log_type == "weird":
            weird_counts[flow_id] += 1

    features: list[FlowFeature] = []
    for record in records:
        if record.log_type != "conn":
            continue
        flow_id = _flow_id(record)
        fields = record.fields
        origin_bytes = _number(fields.get("orig_bytes"))
        response_bytes = _number(fields.get("resp_bytes"))
        origin_packets = _number(fields.get("orig_pkts"))
        response_packets = _number(fields.get("resp_pkts"))
        features.append(
            FlowFeature(
                flow_id=flow_id,
                timestamp=_number(fields.get("ts"), minimum=None),
                source_ip=_text(fields.get("id.orig_h")),
                destination_ip=_text(fields.get("id.resp_h")),
                source_port=_integer(fields.get("id.orig_p")),
                destination_port=_integer(fields.get("id.resp_p")),
                protocol=_text(fields.get("proto")),
                service=_text(fields.get("service")),
                connection_state=_text(fields.get("conn_state")),
                duration=_number(fields.get("duration")),
                origin_bytes=origin_bytes,
                response_bytes=response_bytes,
                total_bytes=origin_bytes + response_bytes,
                outbound_inbound_ratio=_safe_ratio(origin_bytes, response_bytes),
                missed_bytes=_number(fields.get("missed_bytes")),
                origin_packets=origin_packets,
                response_packets=response_packets,
                total_packets=origin_packets + response_packets,
                dns_query_count=dns_counts[flow_id],
                http_event_count=http_counts[flow_id],
                weird_event_count=weird_counts[flow_id],
            )
        )

    return features


def build_host_window_features(
    records: list[ZeekRecord],
    *,
    window_seconds: int = 60,
    run_id: str | None = None,
) -> list[HostWindowFeature]:
    if window_seconds <= 0:
        raise ValueError("window_seconds must be greater than 0")

    windows: dict[tuple[str, float], dict[str, Any]] = defaultdict(_empty_window)

    for record in records:
        source_ip = _source_ip(record)
        timestamp = _timestamp(record)
        if not source_ip or timestamp is None:
            continue
        window_start = math.floor(timestamp / window_seconds) * window_seconds
        bucket = windows[(source_ip, float(window_start))]

        if record.log_type == "conn":
            _add_connection(bucket, record)
        elif record.log_type == "dns":
            _add_dns(bucket, record)
        elif record.log_type == "http":
            bucket["http_event_count"] += 1
        elif record.log_type == "weird":
            bucket["weird_event_count"] += 1

    features: list[HostWindowFeature] = []
    for (source_ip, window_start), bucket in sorted(windows.items()):
        features.append(_bucket_to_host_window(bucket, source_ip, window_start, window_seconds, run_id))
    return features


def _source_ip(record: ZeekRecord) -> str | None:
    source_ip = record.fields.get("id.orig_h")
    if source_ip in (None, "-", ""):
        return None
    return str(source_ip)


def _empty_window() -> dict[str, Any]:
    return {
        "timestamps": [],
        "destination_ips": set(),
        "destination_ports": set(),
        "services": set(),
        "states": [],
        "durations": [],
        "origin_bytes": [],
        "response_bytes": [],
        "dns_queries": [],
        "dns_qtypes": [],
        "dns_rcodes": [],
        "http_event_count": 0,
        "weird_event_count": 0,
    }


def _add_connection(bucket: dict[str, Any], record: ZeekRecord) -> None:
    fields = record.fields
    timestamp = _timestamp(record)
    if timestamp is not None:
        bucket["timestamps"].append(timestamp)

    destination_ip = fields.get("id.resp_h")
    if destination_ip not in (None, "-", ""):
        bucket["destination_ips"].add(str(destination_ip))

    destination_port = _integer(fields.get("id.resp_p"))
    if destination_port:
        bucket["destination_ports"].add(destination_port)

    service = _text(fields.get("service"))
    if service != "unknown":
        bucket["services"].add(service)

    bucket["states"].append(_text(fields.get("conn_state")))
    bucket["durations"].append(_number(fields.get("duration")))
    bucket["origin_bytes"].append(_number(fields.get("orig_bytes")))
    bucket["response_bytes"].append(_number(fields.get("resp_bytes")))


def _add_dns(bucket: dict[str, Any], record: ZeekRecord) -> None:
    fields = record.fields
    bucket["dns_queries"].append(_normalize_dns_query(_text(fields.get("query"), "")))
    bucket["dns_qtypes"].append(_text(fields.get("qtype_name"), ""))
    bucket["dns_rcodes"].append(_text(fields.get("rcode_name"), ""))


def _bucket_to_host_window(
    bucket: dict[str, Any],
    source_ip: str,
    window_start: float,
    window_seconds: int,
    run_id: str | None,
) -> HostWindowFeature:
    states = bucket["states"]
    durations = bucket["durations"]
    origin_bytes = bucket["origin_bytes"]
    response_bytes = bucket["response_bytes"]
    dns_queries = bucket["dns_queries"]
    dns_rcodes = bucket["dns_rcodes"]
    dns_qtypes = bucket["dns_qtypes"]

    connection_count = len(states)
    failed_count = sum(1 for state in states if state in FAILED_CONNECTION_STATES)
    rejected_count = sum(1 for state in states if state in REJECTED_CONNECTION_STATES)
    short_count = sum(1 for duration in durations if duration <= SHORT_CONNECTION_MAX_DURATION)
    zero_response_count = sum(1 for value in response_bytes if value <= 0)
    total_origin_bytes = sum(origin_bytes)
    total_response_bytes = sum(response_bytes)
    total_bytes = total_origin_bytes + total_response_bytes
    interarrival_mean, interarrival_cv = _interarrival_stats(bucket["timestamps"])
    entropies = [_dns_entropy(query) for query in dns_queries]
    query_lengths = [len(query) for query in dns_queries]
    dns_query_count = len(dns_queries)

    return HostWindowFeature(
        run_id=run_id,
        window_start=window_start,
        window_end=window_start + window_seconds,
        source_ip=source_ip,
        connection_count=connection_count,
        unique_destination_ip_count=len(bucket["destination_ips"]),
        unique_destination_port_count=len(bucket["destination_ports"]),
        unique_service_count=len(bucket["services"]),
        failed_connection_count=failed_count,
        failed_connection_ratio=_safe_ratio(failed_count, connection_count),
        rejected_connection_ratio=_safe_ratio(rejected_count, connection_count),
        short_connection_ratio=_safe_ratio(short_count, connection_count),
        zero_response_ratio=_safe_ratio(zero_response_count, connection_count),
        total_origin_bytes=total_origin_bytes,
        total_response_bytes=total_response_bytes,
        total_bytes=total_bytes,
        outbound_inbound_byte_ratio=_safe_ratio(total_origin_bytes, total_response_bytes),
        mean_connection_duration=_mean(durations),
        maximum_connection_duration=max(durations, default=0.0),
        mean_interarrival_time=interarrival_mean,
        interarrival_coefficient_of_variation=interarrival_cv,
        dns_query_count=dns_query_count,
        unique_dns_query_count=len(set(query for query in dns_queries if query)),
        nxdomain_ratio=_safe_ratio(sum(1 for rcode in dns_rcodes if rcode.upper() == "NXDOMAIN"), dns_query_count),
        mean_dns_query_length=_mean(query_lengths),
        maximum_dns_query_length=max(query_lengths, default=0),
        mean_dns_query_entropy=_mean(entropies),
        maximum_dns_query_entropy=max(entropies, default=0.0),
        txt_query_ratio=_safe_ratio(sum(1 for qtype in dns_qtypes if qtype.upper() == "TXT"), dns_query_count),
        dns_to_connection_ratio=_safe_ratio(dns_query_count, connection_count),
        http_event_count=bucket["http_event_count"],
        weird_event_count=bucket["weird_event_count"],
    )


def _interarrival_stats(timestamps: list[float]) -> tuple[float, float]:
    if len(timestamps) < 2:
        return 0.0, 0.0
    ordered = sorted(timestamps)
    deltas = [current - previous for previous, current in zip(ordered, ordered[1:])]
    mean_delta = _mean(deltas)
    if mean_delta <= 0:
        return mean_delta, 0.0
    stddev = statistics.pstdev(deltas)
    return mean_delta, _safe_ratio(stddev, mean_delta)


def _normalize_dns_query(query: str) -> str:
    return query.strip().lower().removesuffix(".")


def _dns_entropy(query: str) -> float:
    if not query:
        return 0.0
    counts = {character: query.count(character) for character in set(query)}
    length = len(query)
    entropy = -sum((count / length) * math.log2(count / length) for count in counts.values())
    return entropy if math.isfinite(entropy) else 0.0


def _mean(values: list[float] | list[int]) -> float:
    if not values:
        return 0.0
    return sum(float(value) for value in values) / len(values)
