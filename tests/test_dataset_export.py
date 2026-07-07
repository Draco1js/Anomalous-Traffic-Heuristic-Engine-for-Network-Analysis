import json
from pathlib import Path

from ml.datasets.export_features import discover_zeek_logs, export_features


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
