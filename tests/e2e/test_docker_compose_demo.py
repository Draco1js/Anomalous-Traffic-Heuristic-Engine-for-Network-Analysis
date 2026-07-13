import os
import time
from pathlib import Path

import httpx
import pytest


BACKEND_URL = os.getenv("E2E_BACKEND_URL", "http://localhost:8000")
FRONTEND_URL = os.getenv("E2E_FRONTEND_URL", "http://localhost:5173")
FIXTURE = Path("tests/fixtures/pcaps/dns_query.pcap")


pytestmark = pytest.mark.skipif(
    os.getenv("RUN_DOCKER_E2E") != "1",
    reason="Set RUN_DOCKER_E2E=1 after docker compose is running",
)


def test_docker_compose_can_analyze_sample_pcap() -> None:
    with httpx.Client(timeout=10.0) as client:
        assert client.get(f"{BACKEND_URL}/health").json() == {"status": "ok"}
        assert client.get(f"{FRONTEND_URL}/health").json() == {"status": "ok"}
        interfaces = client.get(f"{FRONTEND_URL}/analysis/live-zeek/interfaces")
        interfaces.raise_for_status()
        assert interfaces.json()["interfaces"]
        assert "pcaps" in client.get(f"{FRONTEND_URL}/metrics/summary").json()
        assert isinstance(client.get(f"{FRONTEND_URL}/zeek-findings?limit=5").json(), list)

        with FIXTURE.open("rb") as handle:
            upload = client.post(
                f"{BACKEND_URL}/pcaps/upload",
                files={"file": (FIXTURE.name, handle, "application/vnd.tcpdump.pcap")},
            )
        upload.raise_for_status()

        started = client.post(f"{BACKEND_URL}/analysis/{upload.json()['id']}/start")
        started.raise_for_status()
        job_id = started.json()["id"]

        job = _wait_for_job(client, job_id)

    assert job["status"] == "completed"
    assert job["total_records"] >= 2
    assert job["total_flows"] == 1


def _wait_for_job(client: httpx.Client, job_id: str) -> dict:
    deadline = time.monotonic() + 30.0
    while time.monotonic() < deadline:
        response = client.get(f"{BACKEND_URL}/analysis/jobs/{job_id}")
        response.raise_for_status()
        job = response.json()
        if job["status"] in {"completed", "failed"}:
            return job
        time.sleep(1.0)
    raise AssertionError(f"Timed out waiting for job {job_id}")
