from pathlib import Path

from backend.app.database.sqlite import SQLiteStore
from backend.app.schemas.network import AnalysisReport, NetworkInput
from backend.app.services.jobs import AnalysisJobService
from backend.app.services.live_monitor import LiveMonitorService


def test_live_monitor_runs_repeated_segments_and_stops_at_max_segments(tmp_path: Path) -> None:
    store = SQLiteStore(tmp_path / "monitor.sqlite3")
    seen_sources: list[str] = []

    def fake_analyze(source):
        network_input = source.describe()
        seen_sources.append(network_input.display_name)
        return AnalysisReport(
            input=network_input,
            total_records=0,
            total_flows=0,
            alerts=(),
        )

    job_service = AnalysisJobService(store, analyze_func=fake_analyze)
    monitor_service = LiveMonitorService(store, job_service, sleep_func=lambda seconds: None)
    monitor = monitor_service.start_monitor("en0", segment_seconds=5, max_segments=2)

    completed = monitor_service.run_monitor(monitor["id"])

    assert completed["status"] == "stopped"
    assert completed["jobs_started"] == 2
    assert seen_sources == ["live:en0", "live:en0"]
    jobs = store.list_jobs()
    assert len(jobs) == 2
    assert all(job["input_metadata"]["monitor_session_id"] == monitor["id"] for job in jobs)
    assert all(job["status"] == "completed" for job in jobs)


def test_live_monitor_stop_request_stops_before_next_segment(tmp_path: Path) -> None:
    store = SQLiteStore(tmp_path / "monitor.sqlite3")

    def fake_analyze(source):
        store.request_stop_live_monitor(monitor_id)
        return AnalysisReport(
            input=source.describe(),
            total_records=0,
            total_flows=0,
            alerts=(),
        )

    job_service = AnalysisJobService(store, analyze_func=fake_analyze)
    monitor_service = LiveMonitorService(store, job_service, sleep_func=lambda seconds: None)
    monitor = monitor_service.start_monitor("en0", segment_seconds=5)
    monitor_id = monitor["id"]

    completed = monitor_service.run_monitor(monitor_id)

    assert completed["status"] == "stopped"
    assert completed["jobs_started"] == 1


def test_live_monitor_marks_failures(tmp_path: Path) -> None:
    store = SQLiteStore(tmp_path / "monitor.sqlite3")

    def broken_analyze(source):
        raise RuntimeError("capture failed")

    job_service = AnalysisJobService(store, analyze_func=broken_analyze)
    monitor_service = LiveMonitorService(store, job_service, sleep_func=lambda seconds: None)
    monitor = monitor_service.start_monitor("en0", segment_seconds=5)

    failed = monitor_service.run_monitor(monitor["id"])

    assert failed["status"] == "failed"
    assert "capture failed" in failed["error"]
