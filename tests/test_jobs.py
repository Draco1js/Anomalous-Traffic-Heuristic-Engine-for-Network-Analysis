from pathlib import Path

from backend.app.database.sqlite import SQLiteStore
from backend.app.schemas.network import Alert, AnalysisReport, AnomalyResult, FlowFeature, LlmExplanation, NetworkInput
from backend.app.services.jobs import AnalysisJobService


def test_analysis_job_service_persists_completed_report(tmp_path: Path) -> None:
    pcap_path = tmp_path / "traffic.pcap"
    pcap_path.write_bytes(b"pcap")
    store = SQLiteStore(tmp_path / "jobs.sqlite3")
    pcap = store.create_pcap("traffic.pcap", pcap_path)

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
        return AnalysisReport(
            input=NetworkInput(kind="pcap", location=pcap_path, display_name="traffic.pcap"),
            total_records=3,
            total_flows=1,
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

    job = AnalysisJobService(store, analyze_func=fake_analyze).start_pcap_analysis(pcap["id"])

    assert job["status"] == "completed"
    assert job["total_flows"] == 1
    assert len(store.list_alerts()) == 1


def test_analysis_job_service_marks_failures(tmp_path: Path) -> None:
    pcap_path = tmp_path / "traffic.pcap"
    pcap_path.write_bytes(b"pcap")
    store = SQLiteStore(tmp_path / "jobs.sqlite3")
    pcap = store.create_pcap("traffic.pcap", pcap_path)

    def broken_analyze(source):
        raise RuntimeError("zeek unavailable")

    job = AnalysisJobService(store, analyze_func=broken_analyze).start_pcap_analysis(pcap["id"])

    assert job["status"] == "failed"
    assert job["error"] == "zeek unavailable"


def test_analysis_job_service_can_enqueue_without_running(tmp_path: Path) -> None:
    pcap_path = tmp_path / "traffic.pcap"
    pcap_path.write_bytes(b"pcap")
    store = SQLiteStore(tmp_path / "jobs.sqlite3")
    pcap = store.create_pcap("traffic.pcap", pcap_path)
    enqueued: list[str] = []

    class FakeQueue:
        def enqueue(self, job_id: str) -> str:
            enqueued.append(job_id)
            return "rq-job-1"

    def should_not_run(source):
        raise AssertionError("analysis should not run when queued")

    job = AnalysisJobService(store, analyze_func=should_not_run, queue=FakeQueue()).start_pcap_analysis(pcap["id"])

    assert job["status"] == "queued"
    assert job["queue_job_id"] == "rq-job-1"
    assert enqueued == [job["id"]]


def test_analysis_job_service_can_create_live_job_without_inline_execution(tmp_path: Path) -> None:
    store = SQLiteStore(tmp_path / "jobs.sqlite3")

    def should_not_run(source):
        raise AssertionError("analysis should be deferred")

    job = AnalysisJobService(store, analyze_func=should_not_run).start_live_analysis("en0", duration_seconds=5, run_inline=False)

    assert job["status"] == "queued"
    assert job["input_kind"] == "live_zeek"
    assert store.get_job(job["id"])["status"] == "queued"


def test_live_job_service_persists_partial_reports_before_completion(monkeypatch, tmp_path: Path) -> None:
    store = SQLiteStore(tmp_path / "jobs.sqlite3")
    report = AnalysisReport(
        input=NetworkInput(kind="live_zeek", location="en0", display_name="live:en0"),
        total_records=3,
        total_flows=1,
        alerts=(),
    )
    statuses: list[str] = []

    def fake_analyze(source, progress_callback):
        progress_callback(report)
        statuses.append(store.list_jobs()[0]["status"])
        return report

    monkeypatch.setattr("backend.app.services.jobs.analyze_input", fake_analyze)

    completed = AnalysisJobService(store).start_live_analysis("en0", duration_seconds=5)

    assert statuses == ["running"]
    assert completed["status"] == "completed"
    assert completed["total_records"] == 3
    assert store.get_job_detail(completed["id"])["analysis_detail"]["is_partial"] is False
