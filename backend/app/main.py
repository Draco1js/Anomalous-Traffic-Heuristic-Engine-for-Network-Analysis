from __future__ import annotations

import shutil
from pathlib import Path

from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware

from backend.app.core.config import queue_mode
from backend.app.database.factory import create_store
from backend.app.services.jobs import AnalysisJobService
from backend.app.services.queue import RQAnalysisQueue


app = FastAPI(title="Anomaly Detection Engine", version="0.1.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
UPLOAD_DIR = Path("data/uploads")
STORE = create_store()


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


def get_store():
    return getattr(app.state, "store", STORE)


def get_job_service() -> AnalysisJobService:
    if hasattr(app.state, "job_service"):
        return app.state.job_service
    queue = RQAnalysisQueue() if queue_mode() == "redis" else None
    return AnalysisJobService(get_store(), queue=queue)


@app.post("/pcaps/upload")
def upload_pcap(file: UploadFile = File(...)) -> dict:
    suffix = Path(file.filename or "").suffix.lower()
    if suffix not in {".pcap", ".pcapng"}:
        raise HTTPException(status_code=400, detail="Only .pcap and .pcapng files are supported")

    UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
    target = UPLOAD_DIR / Path(file.filename or "upload.pcap").name
    with target.open("wb") as handle:
        shutil.copyfileobj(file.file, handle)
    return get_store().create_pcap(filename=target.name, path=target)


@app.get("/pcaps")
def list_pcaps() -> list[dict]:
    return get_store().list_pcaps()


@app.get("/pcaps/{pcap_id}")
def get_pcap(pcap_id: str) -> dict:
    try:
        return get_store().get_pcap(pcap_id)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.post("/analysis/{pcap_id}/start")
def start_analysis(pcap_id: str) -> dict:
    try:
        return get_job_service().start_pcap_analysis(pcap_id)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.get("/analysis/jobs/{job_id}")
def get_job(job_id: str) -> dict:
    try:
        return get_store().get_job(job_id)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.get("/alerts")
def list_alerts() -> list[dict]:
    return get_store().list_alerts()


@app.get("/alerts/{alert_id}")
def get_alert(alert_id: str) -> dict:
    try:
        return get_store().get_alert(alert_id)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
