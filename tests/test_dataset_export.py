import json
from pathlib import Path

from backend.app.schemas.network import HostWindowFeature
from ml.datasets.export_features import discover_zeek_logs, export_features
from ml.datasets.export_pcaps import discover_pcaps, export_pcaps


def test_export_features_writes_flowfeature_jsonl(tmp_path: Path) -> None:
    logs_dir = tmp_path / "zeek"
    logs_dir.mkdir()
    (logs_dir / "conn.log").write_text(
        json.dumps(
            {
                "uid": "C1",
                "ts": 10.0,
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
                "conn_state": "SF",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    (logs_dir / "dns.log").write_text(json.dumps({"uid": "C1", "query": "example.com"}) + "\n", encoding="utf-8")
    output = tmp_path / "features.jsonl"

    count = export_features(discover_zeek_logs(logs_dir), output)
    rows = [json.loads(line) for line in output.read_text(encoding="utf-8").splitlines()]

    assert count == 1
    assert rows[0]["flow_id"] == "C1"
    assert rows[0]["destination_port"] == 443
    assert rows[0]["dns_query_count"] == 1
    assert rows[0]["service"] == "ssl"


def test_export_features_writes_host_window_csv_with_identifiers(tmp_path: Path) -> None:
    logs_dir = tmp_path / "zeek"
    logs_dir.mkdir()
    (logs_dir / "conn.log").write_text(
        "\n".join(
            [
                json.dumps(
                    {
                        "uid": "C1",
                        "ts": 10.0,
                        "id.orig_h": "10.0.0.5",
                        "id.orig_p": 53123,
                        "id.resp_h": "203.0.113.10",
                        "id.resp_p": 80,
                        "proto": "tcp",
                        "service": "http",
                        "duration": 1,
                        "orig_bytes": 100,
                        "resp_bytes": 20,
                        "conn_state": "SF",
                    }
                ),
                json.dumps(
                    {
                        "uid": "C2",
                        "ts": 20.0,
                        "id.orig_h": "10.0.0.5",
                        "id.orig_p": 53124,
                        "id.resp_h": "203.0.113.11",
                        "id.resp_p": 443,
                        "proto": "tcp",
                        "service": "ssl",
                        "duration": 1,
                        "orig_bytes": 100,
                        "resp_bytes": 0,
                        "conn_state": "REJ",
                    }
                ),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (logs_dir / "dns.log").write_text(
        json.dumps(
            {
                "uid": "D1",
                "ts": 21.0,
                "id.orig_h": "10.0.0.5",
                "query": "example.com",
                "qtype_name": "TXT",
                "rcode_name": "NXDOMAIN",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    output = tmp_path / "host_windows.csv"

    count = export_features(
        discover_zeek_logs(logs_dir),
        output,
        feature_type="host_window",
        output_format="csv",
        run_id="capture-1",
    )
    rows = output.read_text(encoding="utf-8").splitlines()

    assert count == 1
    assert "run_id,window_start,window_end,source_ip" in rows[0]
    assert "capture-1,0.0,60.0,10.0.0.5" in rows[1]
    assert ",2,2,2," in rows[1]


def test_discover_zeek_logs_ignores_unrelated_files(tmp_path: Path) -> None:
    logs_dir = tmp_path / "zeek"
    logs_dir.mkdir()
    conn_log = logs_dir / "conn.log"
    conn_log.write_text("", encoding="utf-8")
    (logs_dir / "notes.txt").write_text("ignore", encoding="utf-8")

    assert discover_zeek_logs(logs_dir) == [conn_log]


def test_discover_pcaps_finds_supported_extensions(tmp_path: Path) -> None:
    first = tmp_path / "capture.pcap"
    second = tmp_path / "nested" / "capture.pcapng"
    first.write_bytes(b"pcap")
    second.parent.mkdir()
    second.write_bytes(b"pcapng")
    (tmp_path / "notes.txt").write_text("ignore", encoding="utf-8")

    assert discover_pcaps([tmp_path]) == [first]
    assert discover_pcaps([tmp_path], recursive=True) == [first, second]


def test_export_pcaps_writes_host_window_rows(monkeypatch, tmp_path: Path) -> None:
    pcap = tmp_path / "rat.pcap"
    pcap.write_bytes(b"pcap")
    output = tmp_path / "host_windows.jsonl"

    def fake_pcap_to_features(pcap_path, *, runner, feature_type, window_seconds):
        assert pcap_path == pcap
        assert feature_type == "host_window"
        assert window_seconds == 60
        return [
            HostWindowFeature(
                run_id=pcap_path.stem,
                window_start=0,
                window_end=60,
                source_ip="10.0.0.5",
                connection_count=1,
                unique_destination_ip_count=1,
                unique_destination_port_count=1,
                unique_service_count=1,
                failed_connection_count=0,
                failed_connection_ratio=0,
                rejected_connection_ratio=0,
                short_connection_ratio=1,
                zero_response_ratio=0,
                total_origin_bytes=100,
                total_response_bytes=50,
                total_bytes=150,
                outbound_inbound_byte_ratio=2,
                mean_connection_duration=0.5,
                maximum_connection_duration=0.5,
                mean_interarrival_time=0,
                interarrival_coefficient_of_variation=0,
                dns_query_count=0,
                unique_dns_query_count=0,
                nxdomain_ratio=0,
                mean_dns_query_length=0,
                maximum_dns_query_length=0,
                mean_dns_query_entropy=0,
                maximum_dns_query_entropy=0,
                txt_query_ratio=0,
                dns_to_connection_ratio=0,
                http_event_count=0,
                weird_event_count=0,
            )
        ]

    monkeypatch.setattr("ml.datasets.export_pcaps._pcap_to_features", fake_pcap_to_features)

    result = export_pcaps([pcap], output)
    rows = [json.loads(line) for line in output.read_text(encoding="utf-8").splitlines()]

    assert result.row_count == 1
    assert result.processed_pcaps == (pcap,)
    assert result.failed_pcaps == ()
    assert rows[0]["run_id"] == "rat"
    assert rows[0]["source_ip"] == "10.0.0.5"
