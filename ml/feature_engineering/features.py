from __future__ import annotations

from collections import defaultdict
from typing import Any

from backend.app.schemas.network import FlowFeature, ZeekRecord


def _number(value: Any) -> float:
    if value in (None, "-", ""):
        return 0.0
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0.0


def _text(value: Any, default: str = "unknown") -> str:
    if value in (None, "-", ""):
        return default
    return str(value)


def _flow_id(record: ZeekRecord) -> str:
    fields = record.fields
    if fields.get("uid"):
        return str(fields["uid"])
    return "|".join(
        [
            _text(fields.get("id.orig_h")),
            _text(fields.get("id.resp_h")),
            _text(fields.get("id.orig_p")),
            _text(fields.get("id.resp_p")),
            _text(fields.get("proto")),
        ]
    )


def build_flow_features(records: list[ZeekRecord]) -> list[FlowFeature]:
    conn_by_uid: dict[str, ZeekRecord] = {}
    dns_counts: dict[str, int] = defaultdict(int)
    http_counts: dict[str, int] = defaultdict(int)
    weird_counts: dict[str, int] = defaultdict(int)
    destination_ports: dict[str, set[int]] = defaultdict(set)

    for record in records:
        flow_id = _flow_id(record)
        if record.log_type == "conn":
            conn_by_uid[flow_id] = record
            port = int(_number(record.fields.get("id.resp_p")))
            if port:
                destination_ports[flow_id].add(port)
        elif record.log_type == "dns":
            dns_counts[flow_id] += 1
        elif record.log_type == "http":
            http_counts[flow_id] += 1
        elif record.log_type == "weird":
            weird_counts[flow_id] += 1

    features: list[FlowFeature] = []
    for flow_id, record in conn_by_uid.items():
        fields = record.fields
        features.append(
            FlowFeature(
                flow_id=flow_id,
                source_ip=_text(fields.get("id.orig_h")),
                destination_ip=_text(fields.get("id.resp_h")),
                protocol=_text(fields.get("proto")),
                service=_text(fields.get("service")),
                duration=_number(fields.get("duration")),
                origin_bytes=_number(fields.get("orig_bytes")),
                response_bytes=_number(fields.get("resp_bytes")),
                missed_bytes=_number(fields.get("missed_bytes")),
                dns_query_count=dns_counts[flow_id],
                http_event_count=http_counts[flow_id],
                weird_event_count=weird_counts[flow_id],
                unique_destination_ports=len(destination_ports[flow_id]),
                connection_state=_text(fields.get("conn_state")),
            )
        )

    return features
