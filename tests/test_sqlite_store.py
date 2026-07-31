from pathlib import Path

from backend.app.database.sqlite import SQLiteStore
from backend.app.schemas.network import Alert, AnalysisReport, AnomalyResult, FlowFeature, LlmExplanation, NetworkInput, ZeekRecord
from backend.app.services.findings import extract_zeek_findings


def _report() -> AnalysisReport:
    flow = FlowFeature(
        flow_id="C1",
        timestamp=0.0,
        source_ip="10.0.0.5",
        destination_ip="203.0.113.10",
        source_port=12345,
        destination_port=443,
        protocol="tcp",
        service="unknown",
        connection_state="REJ",
        duration=800.0,
        origin_bytes=2_000_000.0,
        response_bytes=10.0,
        total_bytes=2_000_010.0,
        outbound_inbound_ratio=200_000.0,
        missed_bytes=5.0,
        origin_packets=10.0,
        response_packets=1.0,
        total_packets=11.0,
        dns_query_count=0,
        http_event_count=0,
        weird_event_count=3,
    )
    anomaly = AnomalyResult(
        flow_id="C1",
        score=0.92,
        threshold=0.65,
        is_anomaly=True,
        severity="critical",
        reasons=("3 Zeek weird event(s)",),
    )
    explanation = LlmExplanation(provider="local", model="template", text="Critical alert", used_fallback=True)
    records = (
        ZeekRecord(log_type="conn", fields={"uid": "C1", "id.orig_h": "10.0.0.5"}),
        ZeekRecord(log_type="weird", fields={"ts": 1622130530.134967, "name": "ip_hdr_len_zero", "source": "IP", "notice": False}),
    )
    return AnalysisReport(
        input=NetworkInput(kind="pcap", location=Path("traffic.pcap"), display_name="traffic.pcap"),
        total_records=3,
        total_flows=1,
        alerts=(Alert(flow=flow, anomaly=anomaly, explanation=explanation),),
        zeek_logs=("data/zeek_logs/traffic/conn.log",),
        zeek_records=records,
        zeek_findings=extract_zeek_findings(records),
        flow_features=(flow,),
    )


def test_sqlite_store_persists_pcap_job_and_alert(tmp_path: Path) -> None:
    store = SQLiteStore(tmp_path / "test.sqlite3")

    pcap = store.create_pcap("traffic.pcap", tmp_path / "traffic.pcap")
    job = store.create_job(pcap["id"])
    store.mark_job_running(job["id"])
    completed = store.complete_job(job["id"], _report())
    alerts = store.list_alerts()

    assert completed["status"] == "completed"
    assert completed["total_records"] == 3
    assert completed["total_flows"] == 1
    assert len(alerts) == 1
    assert alerts[0]["severity"] == "critical"
    assert alerts[0]["flow"]["source_ip"] == "10.0.0.5"
    assert alerts[0]["explanation"]["used_fallback"] is True
    findings = store.list_zeek_findings()
    assert len(findings) == 1
    assert findings[0]["name"] == "ip_hdr_len_zero"
    assert findings[0]["severity"] == "informational"
    assert findings[0]["record"]["fields"]["source"] == "IP"


def test_sqlite_store_returns_completed_job_detail(tmp_path: Path) -> None:
    store = SQLiteStore(tmp_path / "test.sqlite3")
    pcap = store.create_pcap("traffic.pcap", tmp_path / "traffic.pcap")
    job = store.create_job(pcap["id"])
    store.mark_job_running(job["id"])
    store.complete_job(job["id"], _report())

    detail = store.get_job_detail(job["id"])

    assert detail["status"] == "completed"
    assert len(detail["alerts"]) == 1
    assert detail["analysis_detail"]["zeek_logs"] == ["data/zeek_logs/traffic/conn.log"]
    assert detail["analysis_detail"]["zeek_records"][0]["fields"]["uid"] == "C1"
    assert detail["analysis_detail"]["zeek_findings"][0]["name"] == "ip_hdr_len_zero"
    assert detail["zeek_findings"][0]["name"] == "ip_hdr_len_zero"
    assert detail["analysis_detail"]["flow_features"][0]["destination_port"] == 443


def test_sqlite_store_replaces_live_progress_without_duplicate_events(tmp_path: Path) -> None:
    store = SQLiteStore(tmp_path / "test.sqlite3")
    job = store.create_live_job("en0", 60)
    store.mark_job_running(job["id"])

    progress = store.update_job_progress(job["id"], _report())
    partial_detail = store.get_job_detail(job["id"])
    alert_id = partial_detail["alerts"][0]["id"]
    finding_id = partial_detail["zeek_findings"][0]["id"]
    completed = store.complete_job(job["id"], _report())
    final_detail = store.get_job_detail(job["id"])

    assert progress["status"] == "running"
    assert partial_detail["analysis_detail"]["is_partial"] is True
    assert completed["status"] == "completed"
    assert final_detail["analysis_detail"]["is_partial"] is False
    assert [alert["id"] for alert in final_detail["alerts"]] == [alert_id]
    assert [finding["id"] for finding in final_detail["zeek_findings"]] == [finding_id]
    assert len(store.list_alerts()) == 1
    assert len(store.list_zeek_findings()) == 1


def test_sqlite_store_creates_live_job(tmp_path: Path) -> None:
    store = SQLiteStore(tmp_path / "test.sqlite3")

    job = store.create_live_job("en0", 5)

    assert job["pcap_id"] is None
    assert job["input_kind"] == "live_zeek"
    assert job["input_location"] == "en0"
    assert job["display_name"] == "live:en0"
    assert job["input_metadata"] == {"interface": "en0", "duration_seconds": 5}


def test_sqlite_store_creates_and_stops_live_monitor(tmp_path: Path) -> None:
    store = SQLiteStore(tmp_path / "test.sqlite3")

    monitor = store.create_live_monitor("en0", 5, max_segments=2)
    job = store.create_live_job("en0", 5, monitor_session_id=monitor["id"])
    stopping = store.request_stop_live_monitor(monitor["id"])
    stopped = store.mark_live_monitor_stopped(monitor["id"])
    summary = store.metrics_summary()

    assert monitor["status"] == "running"
    assert job["input_metadata"]["monitor_session_id"] == monitor["id"]
    assert stopping["status"] == "stopping"
    assert stopped["status"] == "stopped"
    assert stopped["jobs_started"] == 1
    assert summary["live_monitors"] == 1
    assert summary["active_monitors"] == 0


def test_sqlite_store_stops_active_live_monitors_after_restart(tmp_path: Path) -> None:
    store = SQLiteStore(tmp_path / "test.sqlite3")
    running = store.create_live_monitor("en0", 5)
    stopping = store.create_live_monitor("en1", 5)
    already_stopped = store.create_live_monitor("en2", 5)
    store.request_stop_live_monitor(stopping["id"])
    store.mark_live_monitor_stopped(already_stopped["id"])

    reconciled = store.mark_active_live_monitors_stopped()

    assert reconciled == 2
    assert store.get_live_monitor(running["id"])["status"] == "stopped"
    assert store.get_live_monitor(stopping["id"])["status"] == "stopped"
    assert store.get_live_monitor(already_stopped["id"])["status"] == "stopped"
    assert store.metrics_summary()["active_monitors"] == 0


def test_sqlite_store_lists_jobs_with_limit_and_summary(tmp_path: Path) -> None:
    store = SQLiteStore(tmp_path / "test.sqlite3")
    pcap = store.create_pcap("traffic.pcap", tmp_path / "traffic.pcap")
    first_job = store.create_job(pcap["id"])
    second_job = store.create_job(pcap["id"])
    store.fail_job(second_job["id"], "zeek failed")

    jobs = store.list_jobs(limit=1)
    summary = store.metrics_summary()

    assert len(jobs) == 1
    assert jobs[0]["id"] in {first_job["id"], second_job["id"]}
    assert summary["pcaps"] == 1
    assert summary["jobs"] == 2
    assert summary["active_jobs"] == 1
    assert summary["failed_jobs"] == 1
    assert summary["zeek_findings"] == 0
    assert summary["live_monitors"] == 0
    assert summary["active_monitors"] == 0
