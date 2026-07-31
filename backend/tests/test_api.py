from fastapi.testclient import TestClient

from backend.app.database.sqlite import SQLiteStore
from backend.app.main import app
from backend.app.schemas.network import Alert, AnalysisReport, AnomalyResult, FlowFeature, LlmExplanation, NetworkInput, ZeekRecord
from backend.app.services.findings import extract_zeek_findings
from backend.app.services.jobs import AnalysisJobService


def test_health_endpoint() -> None:
    client = TestClient(app)

    response = client.get("/health")

    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_model_status_reports_default_rule_baseline(monkeypatch) -> None:
    monkeypatch.delenv("ANOMALY_MODEL_PATH", raising=False)
    client = TestClient(app)

    response = client.get("/model/status")

    assert response.status_code == 200
    payload = response.json()
    assert payload["healthy"] is True
    assert payload["mode"] == "rule_baseline"
    assert payload["observation_type"] == "flow"
    assert payload["model_type"] == "json_rule_baseline"
    assert payload["rule_count"] >= 1


def test_model_status_reports_missing_configured_artifact(monkeypatch, tmp_path) -> None:
    missing = tmp_path / "missing.joblib"
    monkeypatch.setenv("ANOMALY_MODEL_PATH", str(missing))
    client = TestClient(app)

    response = client.get("/model/status")

    assert response.status_code == 200
    payload = response.json()
    assert payload["healthy"] is False
    assert payload["mode"] == "unavailable"
    assert payload["model_type"] == "missing"
    assert str(missing) in payload["error"]


def test_live_interface_endpoint_reports_runtime_interfaces(monkeypatch) -> None:
    from backend.app import main

    monkeypatch.setattr(main, "list_capture_interfaces", lambda: ["eth0", "lo"])
    client = TestClient(app)

    response = client.get("/analysis/live-zeek/interfaces")

    assert response.status_code == 200
    assert response.json() == {"interfaces": ["eth0", "lo"]}


def test_upload_rejects_non_pcap() -> None:
    client = TestClient(app)

    response = client.post("/pcaps/upload", files={"file": ("bad.txt", b"nope")})

    assert response.status_code == 400
    assert response.json()["detail"] == "Only .pcap and .pcapng files are supported"


def test_upload_sanitizes_filename(tmp_path, monkeypatch) -> None:
    from backend.app import main

    store = SQLiteStore(tmp_path / "api.sqlite3")
    app.state.store = store
    monkeypatch.setattr(main, "UPLOAD_DIR", tmp_path / "uploads")
    client = TestClient(app)

    response = client.post("/pcaps/upload", files={"file": ("../../evil traffic.pcap", b"pcap")})

    assert response.status_code == 200
    payload = response.json()
    assert ".." not in payload["filename"]
    assert "/" not in payload["filename"]
    assert payload["filename"].endswith("evil_traffic.pcap")

    del app.state.store


def test_upload_enforces_size_limit(tmp_path, monkeypatch) -> None:
    from backend.app import main

    store = SQLiteStore(tmp_path / "api.sqlite3")
    app.state.store = store
    monkeypatch.setattr(main, "UPLOAD_DIR", tmp_path / "uploads")
    monkeypatch.setenv("MAX_UPLOAD_BYTES", "4")
    client = TestClient(app)

    response = client.post("/pcaps/upload", files={"file": ("traffic.pcap", b"12345")})

    assert response.status_code == 413
    assert list((tmp_path / "uploads").glob("*")) == []

    del app.state.store


def test_security_headers_are_set() -> None:
    client = TestClient(app)

    response = client.get("/health")

    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["referrer-policy"] == "no-referrer"


def test_upload_list_start_job_and_list_alerts(tmp_path) -> None:
    store = SQLiteStore(tmp_path / "api.sqlite3")

    def fake_analyze(source):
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
        records = (
            ZeekRecord(log_type="weird", fields={"ts": 1622130530.134967, "name": "ip_hdr_len_zero", "source": "IP"}),
        )
        return AnalysisReport(
            input=NetworkInput(kind="pcap", location=source.path, display_name="traffic.pcap"),
            total_records=3,
            total_flows=1,
            zeek_records=records,
            zeek_findings=extract_zeek_findings(records),
            alerts=(
                Alert(
                    flow=flow,
                    anomaly=anomaly,
                    explanation=LlmExplanation(
                        provider="local",
                        model="template",
                        text="Critical alert",
                        used_fallback=True,
                    ),
                ),
            ),
        )

    app.state.store = store
    app.state.job_service = AnalysisJobService(store, analyze_func=fake_analyze)
    client = TestClient(app)

    upload = client.post("/pcaps/upload", files={"file": ("traffic.pcap", b"pcap")})
    assert upload.status_code == 200
    pcap_id = upload.json()["id"]

    assert client.get("/pcaps").json()[0]["id"] == pcap_id

    job = client.post(f"/analysis/{pcap_id}/start")
    assert job.status_code == 200
    assert job.json()["status"] == "queued"

    alerts = client.get("/alerts")
    assert alerts.status_code == 200
    assert alerts.json()[0]["severity"] == "critical"

    findings = client.get("/zeek-findings")
    assert findings.status_code == 200
    assert findings.json()[0]["name"] == "ip_hdr_len_zero"

    jobs = client.get("/analysis/jobs?limit=10")
    assert jobs.status_code == 200
    assert jobs.json()[0]["status"] == "completed"

    detail = client.get(f"/analysis/jobs/{job.json()['id']}/detail")
    assert detail.status_code == 200
    assert detail.json()["analysis_detail"]["alert_count"] == 1

    metrics = client.get("/metrics/summary")
    assert metrics.status_code == 200
    assert metrics.json()["pcaps"] == 1
    assert metrics.json()["alerts"] == 1
    assert metrics.json()["zeek_findings"] == 1

    del app.state.store
    del app.state.job_service


def test_start_live_analysis_endpoint_uses_live_job_service(tmp_path) -> None:
    store = SQLiteStore(tmp_path / "api.sqlite3")

    class FakeJobService:
        def __init__(self) -> None:
            self.executed: list[str] = []

        def start_live_analysis(self, interface: str, duration_seconds: int = 60, *, run_inline: bool = True):
            assert interface == "en0"
            assert duration_seconds == 5
            assert run_inline is False
            return {
                "id": "job-live",
                "pcap_id": None,
                "input_kind": "live_zeek",
                "input_location": "en0",
                "display_name": "live:en0",
                "input_metadata": {"interface": "en0", "duration_seconds": 5},
                "status": "queued",
                "error": None,
                "total_records": 0,
                "total_flows": 0,
                "created_at": "2026-07-07T00:00:00Z",
                "updated_at": "2026-07-07T00:00:00Z",
            }

        def execute_job(self, job_id: str):
            self.executed.append(job_id)
            return {"id": job_id, "status": "completed"}

    app.state.store = store
    fake_service = FakeJobService()
    app.state.job_service = fake_service
    client = TestClient(app)

    response = client.post("/analysis/live-zeek/start", json={"interface": "en0", "duration_seconds": 5})

    assert response.status_code == 200
    assert response.json()["input_kind"] == "live_zeek"
    assert response.json()["input_metadata"]["duration_seconds"] == 5
    assert fake_service.executed == ["job-live"]

    del app.state.store
    del app.state.job_service


def test_live_monitor_routes_start_list_and_stop(tmp_path) -> None:
    store = SQLiteStore(tmp_path / "api.sqlite3")

    class FakeLiveMonitorService:
        def __init__(self) -> None:
            self.started_with = None
            self.ran: list[str] = []
            self.stopped: list[str] = []

        def start_monitor(self, interface: str, *, segment_seconds: int = 60, max_segments: int | None = None):
            self.started_with = (interface, segment_seconds, max_segments)
            return store.create_live_monitor(interface, segment_seconds, max_segments=max_segments)

        def run_monitor(self, monitor_id: str):
            self.ran.append(monitor_id)
            return store.mark_live_monitor_stopped(monitor_id)

        def stop_monitor(self, monitor_id: str):
            self.stopped.append(monitor_id)
            return store.request_stop_live_monitor(monitor_id)

    app.state.store = store
    fake_service = FakeLiveMonitorService()
    app.state.live_monitor_service = fake_service
    client = TestClient(app)

    started = client.post(
        "/analysis/live-zeek/monitors/start",
        json={"interface": "en0", "segment_seconds": 5, "max_segments": 1},
    )
    monitor_id = started.json()["id"]
    listed = client.get("/analysis/live-zeek/monitors")
    stopped = client.post(f"/analysis/live-zeek/monitors/{monitor_id}/stop")

    assert started.status_code == 200
    assert fake_service.started_with == ("en0", 5, 1)
    assert fake_service.ran == [monitor_id]
    assert listed.status_code == 200
    assert listed.json()[0]["id"] == monitor_id
    assert stopped.status_code == 200
    assert fake_service.stopped == [monitor_id]

    del app.state.store
    del app.state.live_monitor_service


def test_app_startup_stops_orphaned_live_monitors(tmp_path) -> None:
    store = SQLiteStore(tmp_path / "api.sqlite3")
    running = store.create_live_monitor("en0", 5)
    stopping = store.create_live_monitor("en1", 5)
    store.request_stop_live_monitor(stopping["id"])
    app.state.store = store

    try:
        with TestClient(app):
            assert store.get_live_monitor(running["id"])["status"] == "stopped"
            assert store.get_live_monitor(stopping["id"])["status"] == "stopped"
    finally:
        del app.state.store


def test_list_endpoints_reject_excessive_limits(tmp_path) -> None:
    store = SQLiteStore(tmp_path / "api.sqlite3")
    app.state.store = store
    client = TestClient(app)

    response = client.get("/alerts?limit=1000")

    assert response.status_code == 422

    del app.state.store
