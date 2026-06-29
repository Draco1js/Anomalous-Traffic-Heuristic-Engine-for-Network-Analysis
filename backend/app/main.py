from __future__ import annotations

import shutil
from pathlib import Path

from fastapi import FastAPI, File, HTTPException, UploadFile

from backend.app.services.input_sources import PcapInputSource
from backend.app.services.pipeline import analyze_input
from backend.app.services.zeek import ZeekUnavailableError


app = FastAPI(title="Anomaly Detection Engine", version="0.1.0")
UPLOAD_DIR = Path("data/uploads")


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/pcaps/upload")
def upload_pcap(file: UploadFile = File(...)) -> dict[str, str]:
    suffix = Path(file.filename or "").suffix.lower()
    if suffix not in {".pcap", ".pcapng"}:
        raise HTTPException(status_code=400, detail="Only .pcap and .pcapng files are supported")

    UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
    target = UPLOAD_DIR / Path(file.filename or "upload.pcap").name
    with target.open("wb") as handle:
        shutil.copyfileobj(file.file, handle)
    return {"filename": target.name, "path": str(target)}


@app.post("/analysis/pcap/{filename}")
def analyze_pcap(filename: str) -> dict:
    path = UPLOAD_DIR / Path(filename).name
    try:
        report = analyze_input(PcapInputSource(path))
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ZeekUnavailableError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    return {
        "input": report.input.display_name,
        "total_records": report.total_records,
        "total_flows": report.total_flows,
        "alerts": [
            {
                "flow_id": alert.flow.flow_id,
                "severity": alert.anomaly.severity,
                "score": alert.anomaly.score,
                "reasons": alert.anomaly.reasons,
                "explanation": alert.explanation.text if alert.explanation else None,
            }
            for alert in report.alerts
        ],
    }
