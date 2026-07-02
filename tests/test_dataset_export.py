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
    assert rows[0]["dns_query_count"] == 1
    assert rows[0]["service"] == "ssl"


def test_discover_zeek_logs_ignores_unrelated_files(tmp_path: Path) -> None:
    logs_dir = tmp_path / "zeek"
    logs_dir.mkdir()
    conn_log = logs_dir / "conn.log"
    conn_log.write_text("", encoding="utf-8")
    (logs_dir / "notes.txt").write_text("ignore", encoding="utf-8")

    assert discover_zeek_logs(logs_dir) == [conn_log]
