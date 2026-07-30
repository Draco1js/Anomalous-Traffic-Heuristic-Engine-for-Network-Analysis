from backend.app.schemas.network import FlowFeature
from ml.inference.behavioral import detect_behavioral_anomalies


def _flow(index: int, *, port: int = 21, duration: float = 2.0, total_bytes: float = 161.0) -> FlowFeature:
    return FlowFeature(
        flow_id=f"C{index}",
        timestamp=960 + index * 2,
        source_ip="192.168.56.1",
        destination_ip="192.168.56.101",
        source_port=54_000 + index,
        destination_port=port,
        protocol="tcp",
        service="ftp",
        connection_state="SF",
        duration=duration,
        origin_bytes=24,
        response_bytes=total_bytes - 24,
        total_bytes=total_bytes,
        outbound_inbound_ratio=0.2,
        missed_bytes=0,
        origin_packets=11,
        response_packets=9,
        total_packets=20,
        dns_query_count=0,
        http_event_count=0,
        weird_event_count=0,
    )


def test_detects_repeated_successful_tcp_connections_to_authentication_service() -> None:
    results = detect_behavioral_anomalies([_flow(index) for index in range(15)], run_id="ftp/bruteforce.pcap")

    assert len(results) == 1
    assert results[0].is_anomaly is True
    assert results[0].severity == "critical"
    assert "brute-force" in results[0].reasons[1]


def test_ignores_small_bursts_and_non_authentication_services() -> None:
    assert detect_behavioral_anomalies([_flow(index) for index in range(9)]) == []
    assert detect_behavioral_anomalies([_flow(index, port=443) for index in range(20)]) == []


def test_ignores_large_data_transfers_to_authentication_services() -> None:
    assert detect_behavioral_anomalies([_flow(index, total_bytes=50_000) for index in range(15)]) == []
