from backend.app.schemas.network import FlowFeature
from ml.inference.baseline import BaselineAnomalyModel


def _feature(**overrides):
    data = {
        "flow_id": "C1",
        "timestamp": 0.0,
        "source_ip": "10.0.0.5",
        "destination_ip": "203.0.113.10",
        "source_port": 12345,
        "destination_port": 443,
        "protocol": "tcp",
        "service": "ssl",
        "connection_state": "SF",
        "duration": 1.0,
        "origin_bytes": 100.0,
        "response_bytes": 100.0,
        "total_bytes": 200.0,
        "outbound_inbound_ratio": 1.0,
        "missed_bytes": 0.0,
        "origin_packets": 2.0,
        "response_packets": 2.0,
        "total_packets": 4.0,
        "dns_query_count": 0,
        "http_event_count": 0,
        "weird_event_count": 0,
    }
    data.update(overrides)
    return FlowFeature(**data)


def test_baseline_model_keeps_normal_flow_below_threshold() -> None:
    result = BaselineAnomalyModel().predict_one(_feature())

    assert result.is_anomaly is False
    assert result.severity == "low"


def test_baseline_model_flags_high_risk_flow() -> None:
    result = BaselineAnomalyModel().predict_one(
        _feature(
            connection_state="REJ",
            weird_event_count=3,
            missed_bytes=10,
            service="unknown",
        )
    )

    assert result.is_anomaly is True
    assert result.score >= result.threshold
    assert result.severity in {"high", "critical"}


def test_baseline_model_flags_failed_http_session_without_response() -> None:
    result = BaselineAnomalyModel().predict_one(
        _feature(
            service="http",
            connection_state="S0",
            response_bytes=0,
            http_event_count=2,
            weird_event_count=2,
        )
    )

    assert result.is_anomaly is True
    assert "HTTP session had client data but no server response" in result.reasons
