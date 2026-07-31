from __future__ import annotations

from contextlib import asynccontextmanager
import re
from pathlib import Path
from uuid import uuid4

from fastapi import BackgroundTasks, FastAPI, File, HTTPException, Query, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from starlette.datastructures import MutableHeaders
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from backend.app.core.config import app_name, cors_origins, max_upload_bytes, queue_mode, trusted_hosts
from backend.app.database.factory import create_store
from backend.app.services.jobs import AnalysisJobService
from backend.app.services.live_monitor import LiveMonitorService
from backend.app.services.queue import RQAnalysisQueue
from backend.app.services.zeek import list_capture_interfaces
from ml.inference.model_loader import anomaly_model_status


@asynccontextmanager
async def lifespan(_: FastAPI):
    get_store().mark_active_live_monitors_stopped()
    yield


class SecurityHeadersMiddleware:
    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        async def send_with_security_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                headers["X-Content-Type-Options"] = "nosniff"
                headers["X-Frame-Options"] = "DENY"
                headers["Referrer-Policy"] = "no-referrer"
                headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
                headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
            await send(message)

        await self.app(scope, receive, send_with_security_headers)


app = FastAPI(title=app_name(), version="0.1.0", lifespan=lifespan)
app.add_middleware(SecurityHeadersMiddleware)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=trusted_hosts())
app.add_middleware(
    CORSMiddleware,
    allow_origins=cors_origins(),
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
UPLOAD_DIR = Path("data/uploads")
STORE = create_store()
ALLOWED_PCAP_SUFFIXES = {".pcap", ".pcapng"}
SAFE_FILENAME_PATTERN = re.compile(r"[^A-Za-z0-9_.-]+")


class LiveAnalysisRequest(BaseModel):
    interface: str = Field(min_length=1, max_length=64)
    duration_seconds: int = Field(default=60, ge=1, le=3600)


class LiveMonitorRequest(BaseModel):
    interface: str = Field(min_length=1, max_length=64)
    segment_seconds: int = Field(default=60, ge=1, le=3600)
    max_segments: int | None = Field(default=None, ge=1, le=10000)

@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/model/status")
def model_status() -> dict:
    return anomaly_model_status()


def get_store():
    return getattr(app.state, "store", STORE)


def get_job_service() -> AnalysisJobService:
    if hasattr(app.state, "job_service"):
        return app.state.job_service
    queue = RQAnalysisQueue() if queue_mode() == "redis" else None
    return AnalysisJobService(get_store(), queue=queue)


def get_live_monitor_service() -> LiveMonitorService:
    if hasattr(app.state, "live_monitor_service"):
        return app.state.live_monitor_service
    return LiveMonitorService(get_store(), get_job_service())


@app.post("/pcaps/upload")
def upload_pcap(file: UploadFile = File(...)) -> dict:
    suffix = Path(file.filename or "").suffix.lower()
    if suffix not in ALLOWED_PCAP_SUFFIXES:
        raise HTTPException(status_code=400, detail="Only .pcap and .pcapng files are supported")

    UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
    original_name = _safe_filename(file.filename or f"upload{suffix}")
    target = UPLOAD_DIR / f"{uuid4().hex}_{original_name}"
    bytes_written = 0

    try:
        with target.open("wb") as handle:
            while chunk := file.file.read(1024 * 1024):
                bytes_written += len(chunk)
                if bytes_written > max_upload_bytes():
                    raise HTTPException(status_code=413, detail="Uploaded PCAP exceeds the configured size limit")
                handle.write(chunk)
    except Exception:
        target.unlink(missing_ok=True)
        raise

    return get_store().create_pcap(filename=target.name, path=target)


def _safe_filename(filename: str) -> str:
    name = Path(filename).name
    sanitized = SAFE_FILENAME_PATTERN.sub("_", name).strip("._")
    return sanitized or "upload.pcap"


@app.get("/pcaps")
def list_pcaps(
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0),
) -> list[dict]:
    return get_store().list_pcaps(limit=limit, offset=offset)


@app.get("/pcaps/{pcap_id}")
def get_pcap(pcap_id: str) -> dict:
    try:
        return get_store().get_pcap(pcap_id)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.post("/analysis/live-zeek/start")
def start_live_zeek_analysis(payload: LiveAnalysisRequest, background_tasks: BackgroundTasks) -> dict:
    try:
        return _start_live_job(payload, background_tasks)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/analysis/live-zeek/interfaces")
def get_live_zeek_interfaces() -> dict[str, list[str]]:
    return {"interfaces": list_capture_interfaces()}


@app.post("/analysis/live-zeek/monitors/start")
def start_live_zeek_monitor(payload: LiveMonitorRequest, background_tasks: BackgroundTasks) -> dict:
    try:
        service = get_live_monitor_service()
        monitor = service.start_monitor(
            payload.interface,
            segment_seconds=payload.segment_seconds,
            max_segments=payload.max_segments,
        )
        background_tasks.add_task(service.run_monitor, monitor["id"])
        return monitor
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/analysis/live-zeek/monitors")
def list_live_zeek_monitors(
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0),
) -> list[dict]:
    return get_store().list_live_monitors(limit=limit, offset=offset)


@app.get("/analysis/live-zeek/monitors/{monitor_id}")
def get_live_zeek_monitor(monitor_id: str) -> dict:
    try:
        return get_store().get_live_monitor(monitor_id)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.post("/analysis/live-zeek/monitors/{monitor_id}/stop")
def stop_live_zeek_monitor(monitor_id: str) -> dict:
    try:
        return get_live_monitor_service().stop_monitor(monitor_id)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.post("/analysis/{pcap_id}/start")
def start_analysis(pcap_id: str, background_tasks: BackgroundTasks) -> dict:
    try:
        service = get_job_service()
        job = service.start_pcap_analysis(pcap_id, run_inline=False)
        _schedule_inline_job(background_tasks, service, job)
        return job
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.get("/analysis/jobs")
def list_jobs(
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0),
) -> list[dict]:
    return get_store().list_jobs(limit=limit, offset=offset)


@app.get("/analysis/jobs/{job_id}")
def get_job(job_id: str) -> dict:
    try:
        return get_store().get_job(job_id)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.get("/analysis/jobs/{job_id}/detail")
def get_job_detail(job_id: str) -> dict:
    try:
        return get_store().get_job_detail(job_id)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.get("/alerts")
def list_alerts(
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0),
) -> list[dict]:
    return get_store().list_alerts(limit=limit, offset=offset)


@app.get("/alerts/{alert_id}")
def get_alert(alert_id: str) -> dict:
    try:
        return get_store().get_alert(alert_id)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.get("/zeek-findings")
def list_zeek_findings(
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0),
) -> list[dict]:
    return get_store().list_zeek_findings(limit=limit, offset=offset)


@app.get("/metrics/summary")
def metrics_summary() -> dict:
    return get_store().metrics_summary()


def _start_live_job(payload: LiveAnalysisRequest, background_tasks: BackgroundTasks) -> dict:
    service = get_job_service()
    job = service.start_live_analysis(payload.interface, duration_seconds=payload.duration_seconds, run_inline=False)
    _schedule_inline_job(background_tasks, service, job)
    return job


def _schedule_inline_job(background_tasks: BackgroundTasks, service: AnalysisJobService, job: dict) -> None:
    if "queue_job_id" not in job:
        background_tasks.add_task(service.execute_job, job["id"])
