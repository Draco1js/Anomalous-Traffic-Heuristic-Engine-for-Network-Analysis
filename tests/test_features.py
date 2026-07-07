import math

import pytest

from backend.app.schemas.network import ZeekRecord
from ml.feature_engineering.feature_schema import MODEL_FEATURES
from ml.feature_engineering.features import build_flow_features, build_host_window_features


def test_build_flow_features_preserves_per_connection_evidence() -> None:
    records = [
        ZeekRecord(
            "conn",
            {
                "ts": 10.0,
                "uid": "C1",
                "id.orig_h": "10.0.0.5",
                "id.orig_p": 53123,
                "id.resp_h": "203.0.113.10",
                "id.resp_p": 443,
                "proto": "tcp",
                "service": "ssl",
                "duration": 12.5,
                "orig_bytes": 1234,
                "resp_bytes": 456,
                "missed_bytes": 0,
                "orig_pkts": 10,
                "resp_pkts": 6,
                "conn_state": "SF",
            },
        ),
        ZeekRecord("dns", {"ts": 10.1, "uid": "C1", "id.orig_h": "10.0.0.5", "query": "example.com"}),
        ZeekRecord("http", {"ts": 10.2, "uid": "C1", "id.orig_h": "10.0.0.5", "status_code": 200}),
        ZeekRecord("weird", {"ts": 10.3, "uid": "C1", "id.orig_h": "10.0.0.5", "name": "bad_TCP_checksum"}),
    ]

    features = build_flow_features(records)

    assert len(features) == 1
    feature = features[0]
    assert feature.flow_id == "C1"
    assert feature.timestamp == 10.0
    assert feature.source_ip == "10.0.0.5"
    assert feature.source_port == 53123
    assert feature.destination_port == 443
    assert feature.dns_query_count == 1
    assert feature.http_event_count == 1
    assert feature.weird_event_count == 1
    assert feature.total_bytes == 1690.0
    assert feature.outbound_inbound_ratio == pytest.approx(1234 / 456)
    assert feature.origin_packets == 10.0
    assert feature.response_packets == 6.0
    assert feature.total_packets == 16.0
    assert not hasattr(feature, "unique_destination_ports")


def test_flow_fallback_id_includes_timestamp_to_avoid_tuple_collisions() -> None:
    records = [
        _conn(ts=1.0, uid=None, source_port=40000, destination_port=80),
        _conn(ts=2.0, uid=None, source_port=40000, destination_port=80),
    ]

    flow_ids = [feature.flow_id for feature in build_flow_features(records)]

    assert len(set(flow_ids)) == 2
    assert flow_ids[0].split("|") == ["1.0", "10.0.0.5", "203.0.113.10", "40000", "80", "tcp"]
    assert flow_ids[1].split("|") == ["2.0", "10.0.0.5", "203.0.113.10", "40000", "80", "tcp"]


def test_flow_ratios_are_safe_for_zero_response_values() -> None:
    feature = build_flow_features([_conn(resp_bytes=0, orig_pkts="bad", duration="-5")])[0]

    assert feature.duration == 0.0
    assert feature.response_bytes == 0.0
    assert feature.outbound_inbound_ratio == 0.0
    assert feature.origin_packets == 0.0
    assert math.isfinite(feature.total_bytes)


def test_build_host_window_features_groups_by_source_ip_and_window() -> None:
    records = [
        _conn(ts=10, uid="A", source_ip="10.0.0.5", destination_ip="203.0.113.1", destination_port=80),
        _conn(ts=20, uid="B", source_ip="10.0.0.5", destination_ip="203.0.113.2", destination_port=443),
        _conn(ts=20, uid="C", source_ip="10.0.0.8", destination_ip="203.0.113.1", destination_port=80),
        _conn(ts=65, uid="D", source_ip="10.0.0.5", destination_ip="203.0.113.3", destination_port=22),
    ]

    features = build_host_window_features(records, window_seconds=60, run_id="run-1")

    assert [(feature.source_ip, feature.window_start) for feature in features] == [
        ("10.0.0.5", 0.0),
        ("10.0.0.5", 60.0),
        ("10.0.0.8", 0.0),
    ]
    first = features[0]
    assert first.run_id == "run-1"
    assert first.window_end == 60.0
    assert first.connection_count == 2
    assert first.unique_destination_ip_count == 2
    assert first.unique_destination_port_count == 2


def test_host_window_connection_aggregates_and_ratios() -> None:
    features = build_host_window_features(
        [
            _conn(
                ts=10,
                uid="A",
                destination_ip="203.0.113.1",
                destination_port=80,
                service="http",
                state="SF",
                duration=0.5,
                orig_bytes=100,
                resp_bytes=50,
            ),
            _conn(
                ts=20,
                uid="B",
                destination_ip="203.0.113.2",
                destination_port=443,
                service="ssl",
                state="REJ",
                duration=2.0,
                orig_bytes=200,
                resp_bytes=0,
            ),
            _conn(
                ts=50,
                uid="C",
                destination_ip="203.0.113.3",
                destination_port=22,
                service="-",
                state="S0",
                duration=1.0,
                orig_bytes=300,
                resp_bytes=100,
            ),
        ]
    )

    feature = features[0]
    assert feature.connection_count == 3
    assert feature.unique_destination_ip_count == 3
    assert feature.unique_destination_port_count == 3
    assert feature.unique_service_count == 2
    assert feature.failed_connection_count == 2
    assert feature.failed_connection_ratio == pytest.approx(2 / 3)
    assert feature.rejected_connection_ratio == pytest.approx(1 / 3)
    assert feature.short_connection_ratio == pytest.approx(2 / 3)
    assert feature.zero_response_ratio == pytest.approx(1 / 3)
    assert feature.total_origin_bytes == 600.0
    assert feature.total_response_bytes == 150.0
    assert feature.total_bytes == 750.0
    assert feature.outbound_inbound_byte_ratio == 4.0
    assert feature.mean_connection_duration == pytest.approx(3.5 / 3)
    assert feature.maximum_connection_duration == 2.0
    assert feature.mean_interarrival_time == 20.0
    assert feature.interarrival_coefficient_of_variation == pytest.approx(0.5)


def test_host_window_dns_http_and_weird_aggregates() -> None:
    records = [
        _conn(ts=10, uid="A"),
        _dns(ts=11, uid="D1", query=" Alpha.Example.COM. ", qtype_name="A", rcode_name="NOERROR"),
        _dns(ts=12, uid="D2", query="alpha.example.com", qtype_name="TXT", rcode_name="NXDOMAIN"),
        _dns(ts=13, uid="D3", query="long-random-ish-value.example", qtype_name="txt", rcode_name="nxdomain"),
        ZeekRecord("http", {"ts": 14, "id.orig_h": "10.0.0.5", "uid": "H1"}),
        ZeekRecord("weird", {"ts": 15, "id.orig_h": "10.0.0.5", "uid": "W1"}),
    ]

    feature = build_host_window_features(records)[0]

    assert feature.dns_query_count == 3
    assert feature.unique_dns_query_count == 2
    assert feature.nxdomain_ratio == pytest.approx(2 / 3)
    assert feature.txt_query_ratio == pytest.approx(2 / 3)
    assert feature.dns_to_connection_ratio == 3.0
    assert feature.mean_dns_query_length > 0
    assert feature.maximum_dns_query_length == len("long-random-ish-value.example")
    assert math.isfinite(feature.mean_dns_query_entropy)
    assert math.isfinite(feature.maximum_dns_query_entropy)
    assert feature.http_event_count == 1
    assert feature.weird_event_count == 1


def test_host_window_skips_records_without_usable_source_or_timestamp() -> None:
    records = [
        ZeekRecord("conn", {"ts": "bad", "id.orig_h": "10.0.0.5", "uid": "bad-ts"}),
        ZeekRecord("conn", {"ts": 10.0, "uid": "missing-source"}),
        _dns(ts=11.0, uid="dns-missing-source", source_ip=""),
        _conn(ts=12.0, uid="good"),
    ]

    features = build_host_window_features(records)

    assert len(features) == 1
    assert features[0].connection_count == 1


def test_host_window_invalid_window_size_raises() -> None:
    with pytest.raises(ValueError, match="window_seconds"):
        build_host_window_features([_conn()], window_seconds=0)


def test_host_window_numeric_model_features_are_finite() -> None:
    feature = build_host_window_features(
        [
            _conn(duration="nan", orig_bytes="-1", resp_bytes="inf", orig_pkts="-2", resp_pkts="nan"),
            _dns(query="", qtype_name="TXT", rcode_name="NXDOMAIN"),
        ]
    )[0]
    payload = feature.model_dump()

    assert all(math.isfinite(float(payload[column])) for column in MODEL_FEATURES)


def _conn(
    *,
    ts=10.0,
    uid: str | None = "C1",
    source_ip: str = "10.0.0.5",
    destination_ip: str = "203.0.113.10",
    source_port=53123,
    destination_port=443,
    proto: str = "tcp",
    service: str = "ssl",
    state: str = "SF",
    duration=1.0,
    orig_bytes=100,
    resp_bytes=50,
    missed_bytes=0,
    orig_pkts=2,
    resp_pkts=1,
) -> ZeekRecord:
    fields = {
        "ts": ts,
        "id.orig_h": source_ip,
        "id.orig_p": source_port,
        "id.resp_h": destination_ip,
        "id.resp_p": destination_port,
        "proto": proto,
        "service": service,
        "conn_state": state,
        "duration": duration,
        "orig_bytes": orig_bytes,
        "resp_bytes": resp_bytes,
        "missed_bytes": missed_bytes,
        "orig_pkts": orig_pkts,
        "resp_pkts": resp_pkts,
    }
    if uid is not None:
        fields["uid"] = uid
    return ZeekRecord("conn", fields)


def _dns(
    *,
    ts=10.0,
    uid: str = "D1",
    source_ip: str = "10.0.0.5",
    query: str = "example.com",
    qtype_name: str = "A",
    rcode_name: str = "NOERROR",
) -> ZeekRecord:
    return ZeekRecord(
        "dns",
        {
            "ts": ts,
            "uid": uid,
            "id.orig_h": source_ip,
            "query": query,
            "qtype_name": qtype_name,
            "rcode_name": rcode_name,
        },
    )
