from fastapi.testclient import TestClient

from backend.app.main import app


def test_health_endpoint() -> None:
    client = TestClient(app)

    response = client.get("/health")

    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_upload_rejects_non_pcap() -> None:
    client = TestClient(app)

    response = client.post("/pcaps/upload", files={"file": ("bad.txt", b"nope")})

    assert response.status_code == 400
    assert response.json()["detail"] == "Only .pcap and .pcapng files are supported"
