from __future__ import annotations

import json
import sqlite3
from dataclasses import asdict
from pathlib import Path
from typing import Any
from uuid import uuid4

from backend.app.schemas.network import Alert, AnalysisReport


class SQLiteStore:
    def __init__(self, path: Path | str = "data/anomaly.sqlite3") -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path)
        connection.row_factory = sqlite3.Row
        return connection

    def _init_schema(self) -> None:
        with self._connect() as connection:
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS pcaps (
                    id TEXT PRIMARY KEY,
                    filename TEXT NOT NULL,
                    path TEXT NOT NULL,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                );

                CREATE TABLE IF NOT EXISTS analysis_jobs (
                    id TEXT PRIMARY KEY,
                    pcap_id TEXT NOT NULL,
                    status TEXT NOT NULL,
                    error TEXT,
                    total_records INTEGER NOT NULL DEFAULT 0,
                    total_flows INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY (pcap_id) REFERENCES pcaps(id)
                );

                CREATE TABLE IF NOT EXISTS anomaly_alerts (
                    id TEXT PRIMARY KEY,
                    job_id TEXT NOT NULL,
                    flow_id TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    score REAL NOT NULL,
                    flow_json TEXT NOT NULL,
                    anomaly_json TEXT NOT NULL,
                    explanation_json TEXT,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY (job_id) REFERENCES analysis_jobs(id)
                );
                """
            )

    def create_pcap(self, filename: str, path: Path) -> dict[str, Any]:
        pcap_id = str(uuid4())
        with self._connect() as connection:
            connection.execute(
                "INSERT INTO pcaps (id, filename, path) VALUES (?, ?, ?)",
                (pcap_id, filename, str(path)),
            )
        return self.get_pcap(pcap_id)

    def list_pcaps(self, limit: int = 50, offset: int = 0) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM pcaps ORDER BY created_at DESC LIMIT ? OFFSET ?",
                (limit, offset),
            ).fetchall()
        return [dict(row) for row in rows]

    def get_pcap(self, pcap_id: str) -> dict[str, Any]:
        with self._connect() as connection:
            row = connection.execute("SELECT * FROM pcaps WHERE id = ?", (pcap_id,)).fetchone()
        if row is None:
            raise KeyError(f"PCAP not found: {pcap_id}")
        return dict(row)

    def create_job(self, pcap_id: str) -> dict[str, Any]:
        job_id = str(uuid4())
        with self._connect() as connection:
            connection.execute(
                "INSERT INTO analysis_jobs (id, pcap_id, status) VALUES (?, ?, ?)",
                (job_id, pcap_id, "queued"),
            )
        return self.get_job(job_id)

    def mark_job_running(self, job_id: str) -> None:
        self._update_job(job_id, status="running")

    def complete_job(self, job_id: str, report: AnalysisReport) -> dict[str, Any]:
        with self._connect() as connection:
            connection.execute(
                """
                UPDATE analysis_jobs
                SET status = ?, total_records = ?, total_flows = ?, error = NULL, updated_at = CURRENT_TIMESTAMP
                WHERE id = ?
                """,
                ("completed", report.total_records, report.total_flows, job_id),
            )
            for alert in report.alerts:
                connection.execute(
                    """
                    INSERT INTO anomaly_alerts
                    (id, job_id, flow_id, severity, score, flow_json, anomaly_json, explanation_json)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        str(uuid4()),
                        job_id,
                        alert.flow.flow_id,
                        alert.anomaly.severity,
                        alert.anomaly.score,
                        _json(asdict(alert.flow)),
                        _json(asdict(alert.anomaly)),
                        _json(asdict(alert.explanation)) if alert.explanation else None,
                    ),
                )
        return self.get_job(job_id)

    def fail_job(self, job_id: str, error: str) -> dict[str, Any]:
        self._update_job(job_id, status="failed", error=error)
        return self.get_job(job_id)

    def get_job(self, job_id: str) -> dict[str, Any]:
        with self._connect() as connection:
            row = connection.execute("SELECT * FROM analysis_jobs WHERE id = ?", (job_id,)).fetchone()
        if row is None:
            raise KeyError(f"Job not found: {job_id}")
        return dict(row)

    def list_jobs(self, limit: int = 50, offset: int = 0) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM analysis_jobs ORDER BY created_at DESC LIMIT ? OFFSET ?",
                (limit, offset),
            ).fetchall()
        return [dict(row) for row in rows]

    def list_alerts(self, limit: int = 50, offset: int = 0) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM anomaly_alerts ORDER BY created_at DESC LIMIT ? OFFSET ?",
                (limit, offset),
            ).fetchall()
        return [_decode_alert(dict(row)) for row in rows]

    def get_alert(self, alert_id: str) -> dict[str, Any]:
        with self._connect() as connection:
            row = connection.execute("SELECT * FROM anomaly_alerts WHERE id = ?", (alert_id,)).fetchone()
        if row is None:
            raise KeyError(f"Alert not found: {alert_id}")
        return _decode_alert(dict(row))

    def metrics_summary(self) -> dict[str, Any]:
        with self._connect() as connection:
            pcap_count = connection.execute("SELECT COUNT(*) FROM pcaps").fetchone()[0]
            job_count = connection.execute("SELECT COUNT(*) FROM analysis_jobs").fetchone()[0]
            active_jobs = connection.execute(
                "SELECT COUNT(*) FROM analysis_jobs WHERE status IN ('queued', 'running')"
            ).fetchone()[0]
            failed_jobs = connection.execute("SELECT COUNT(*) FROM analysis_jobs WHERE status = 'failed'").fetchone()[0]
            alert_count = connection.execute("SELECT COUNT(*) FROM anomaly_alerts").fetchone()[0]
            critical_alerts = connection.execute(
                "SELECT COUNT(*) FROM anomaly_alerts WHERE severity = 'critical'"
            ).fetchone()[0]
        return {
            "pcaps": pcap_count,
            "jobs": job_count,
            "active_jobs": active_jobs,
            "failed_jobs": failed_jobs,
            "alerts": alert_count,
            "critical_alerts": critical_alerts,
        }

    def _update_job(self, job_id: str, **fields: Any) -> None:
        if not fields:
            return
        assignments = ", ".join([f"{field} = ?" for field in fields])
        values = list(fields.values())
        values.append(job_id)
        with self._connect() as connection:
            connection.execute(
                f"UPDATE analysis_jobs SET {assignments}, updated_at = CURRENT_TIMESTAMP WHERE id = ?",
                values,
            )


def _json(value: dict[str, Any]) -> str:
    return json.dumps(value, sort_keys=True)


def _decode_alert(row: dict[str, Any]) -> dict[str, Any]:
    row["flow"] = json.loads(row.pop("flow_json"))
    row["anomaly"] = json.loads(row.pop("anomaly_json"))
    explanation = row.pop("explanation_json")
    row["explanation"] = json.loads(explanation) if explanation else None
    return row
