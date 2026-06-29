from backend.app.schemas.network import ZeekRecord
from ml.feature_engineering.features import build_flow_features


def test_build_flow_features_aggregates_related_zeek_logs() -> None:
    records = [
        ZeekRecord(
            "conn",
            {
                "uid": "C1",
                "id.orig_h": "10.0.0.5",
                "id.resp_h": "203.0.113.10",
                "id.resp_p": 443,
                "proto": "tcp",
                "service": "ssl",
                "duration": 12.5,
                "orig_bytes": 1234,
                "resp_bytes": 456,
                "missed_bytes": 0,
                "conn_state": "SF",
            },
        ),
        ZeekRecord("dns", {"uid": "C1", "query": "example.com"}),
        ZeekRecord("http", {"uid": "C1", "status_code": 200}),
        ZeekRecord("weird", {"uid": "C1", "name": "bad_TCP_checksum"}),
    ]

    features = build_flow_features(records)

    assert len(features) == 1
    feature = features[0]
    assert feature.flow_id == "C1"
    assert feature.source_ip == "10.0.0.5"
    assert feature.dns_query_count == 1
    assert feature.http_event_count == 1
    assert feature.weird_event_count == 1
    assert feature.unique_destination_ports == 1
