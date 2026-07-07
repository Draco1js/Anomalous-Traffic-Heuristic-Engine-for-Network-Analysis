from fastapi.testclient import TestClient

from backend.app.main import app


def test_live_analysis_route_starts_queued_background_job() -> None:
    class FakeJobService:
        def __init__(self) -> None:
            self.started_with = None
            self.executed: list[str] = []

        def start_live_analysis(self, interface: str, duration_seconds: int = 60, *, run_inline: bool = True) -> dict:
            self.started_with = (interface, duration_seconds, run_inline)
            return {
                "id": "job-live",
                "pcap_id": None,
                "input_kind": "live_zeek",
                "input_location": interface,
                "display_name": f"live:{interface}",
                "input_metadata": {"interface": interface, "duration_seconds": duration_seconds},
                "status": "queued",
                "error": None,
                "total_records": 0,
                "total_flows": 0,
                "created_at": "2026-07-07T00:00:00Z",
                "updated_at": "2026-07-07T00:00:00Z",
            }

        def execute_job(self, job_id: str) -> dict:
            self.executed.append(job_id)
            return {"id": job_id, "status": "completed"}

    fake_service = FakeJobService()
    previous_service = getattr(app.state, "job_service", None)
    app.state.job_service = fake_service
    try:
        response = TestClient(app).post("/analysis/live-zeek/start", json={"interface": "en0", "duration_seconds": 5})
    finally:
        if previous_service is None:
            delattr(app.state, "job_service")
        else:
            app.state.job_service = previous_service

    assert response.status_code == 200
    assert response.json()["status"] == "queued"
    assert fake_service.started_with == ("en0", 5, False)
    assert fake_service.executed == ["job-live"]
