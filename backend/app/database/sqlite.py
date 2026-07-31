from __future__ import annotations

import json
import sqlite3
from dataclasses import asdict
from pathlib import Path
from typing import Any
from uuid import uuid4

from backend.app.schemas.network import Alert, AnalysisReport, ZeekFinding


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
                    pcap_id TEXT,
                    input_kind TEXT NOT NULL DEFAULT 'pcap',
                    input_location TEXT NOT NULL DEFAULT '',
                    display_name TEXT NOT NULL DEFAULT '',
                    input_metadata_json TEXT,
                    analysis_detail_json TEXT,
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

                CREATE TABLE IF NOT EXISTS zeek_findings (
                    id TEXT PRIMARY KEY,
                    job_id TEXT NOT NULL,
                    log_type TEXT NOT NULL,
                    name TEXT NOT NULL,
                    source TEXT NOT NULL,
                    ts REAL,
                    uid TEXT,
                    notice INTEGER NOT NULL,
                    severity TEXT NOT NULL,
                    record_json TEXT NOT NULL,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY (job_id) REFERENCES analysis_jobs(id)
                );

                CREATE TABLE IF NOT EXISTS live_monitor_sessions (
                    id TEXT PRIMARY KEY,
                    interface TEXT NOT NULL,
                    segment_seconds INTEGER NOT NULL,
                    max_segments INTEGER,
                    status TEXT NOT NULL,
                    error TEXT,
                    jobs_started INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    stopped_at TEXT
                );
                """
            )
            _ensure_job_schema(connection)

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
        pcap = self.get_pcap(pcap_id)
        job_id = str(uuid4())
        with self._connect() as connection:
            connection.execute(
                """
                INSERT INTO analysis_jobs
                (id, pcap_id, input_kind, input_location, display_name, input_metadata_json, status)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (job_id, pcap_id, "pcap", pcap["path"], pcap["filename"], _json({}), "queued"),
            )
        return self.get_job(job_id)

    def create_live_job(self, interface: str, duration_seconds: int, monitor_session_id: str | None = None) -> dict[str, Any]:
        job_id = str(uuid4())
        metadata = {"interface": interface, "duration_seconds": duration_seconds}
        if monitor_session_id:
            metadata["monitor_session_id"] = monitor_session_id
        with self._connect() as connection:
            connection.execute(
                """
                INSERT INTO analysis_jobs
                (id, pcap_id, input_kind, input_location, display_name, input_metadata_json, status)
                VALUES (?, NULL, ?, ?, ?, ?, ?)
                """,
                (job_id, "live_zeek", interface, f"live:{interface}", _json(metadata), "queued"),
            )
            if monitor_session_id:
                connection.execute(
                    """
                    UPDATE live_monitor_sessions
                    SET jobs_started = jobs_started + 1, updated_at = CURRENT_TIMESTAMP
                    WHERE id = ?
                    """,
                    (monitor_session_id,),
                )
        return self.get_job(job_id)

    def create_live_monitor(self, interface: str, segment_seconds: int, max_segments: int | None = None) -> dict[str, Any]:
        monitor_id = str(uuid4())
        with self._connect() as connection:
            connection.execute(
                """
                INSERT INTO live_monitor_sessions
                (id, interface, segment_seconds, max_segments, status)
                VALUES (?, ?, ?, ?, ?)
                """,
                (monitor_id, interface, segment_seconds, max_segments, "running"),
            )
        return self.get_live_monitor(monitor_id)

    def list_live_monitors(self, limit: int = 50, offset: int = 0) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM live_monitor_sessions ORDER BY created_at DESC LIMIT ? OFFSET ?",
                (limit, offset),
            ).fetchall()
        return [dict(row) for row in rows]

    def get_live_monitor(self, monitor_id: str) -> dict[str, Any]:
        with self._connect() as connection:
            row = connection.execute("SELECT * FROM live_monitor_sessions WHERE id = ?", (monitor_id,)).fetchone()
        if row is None:
            raise KeyError(f"Live monitor not found: {monitor_id}")
        return dict(row)

    def request_stop_live_monitor(self, monitor_id: str) -> dict[str, Any]:
        with self._connect() as connection:
            connection.execute(
                """
                UPDATE live_monitor_sessions
                SET status = CASE WHEN status = 'running' THEN 'stopping' ELSE status END,
                    updated_at = CURRENT_TIMESTAMP
                WHERE id = ?
                """,
                (monitor_id,),
            )
        return self.get_live_monitor(monitor_id)

    def mark_live_monitor_stopped(self, monitor_id: str) -> dict[str, Any]:
        with self._connect() as connection:
            connection.execute(
                """
                UPDATE live_monitor_sessions
                SET status = 'stopped', updated_at = CURRENT_TIMESTAMP, stopped_at = CURRENT_TIMESTAMP
                WHERE id = ?
                """,
                (monitor_id,),
            )
        return self.get_live_monitor(monitor_id)

    def mark_active_live_monitors_stopped(self) -> int:
        with self._connect() as connection:
            cursor = connection.execute(
                """
                UPDATE live_monitor_sessions
                SET status = 'stopped', updated_at = CURRENT_TIMESTAMP, stopped_at = CURRENT_TIMESTAMP
                WHERE status IN ('running', 'stopping')
                """
            )
        return cursor.rowcount

    def fail_live_monitor(self, monitor_id: str, error: str) -> dict[str, Any]:
        with self._connect() as connection:
            connection.execute(
                """
                UPDATE live_monitor_sessions
                SET status = 'failed', error = ?, updated_at = CURRENT_TIMESTAMP, stopped_at = CURRENT_TIMESTAMP
                WHERE id = ?
                """,
                (error, monitor_id),
            )
        return self.get_live_monitor(monitor_id)

    def mark_job_running(self, job_id: str) -> None:
        self._update_job(job_id, status="running")

    def update_job_progress(self, job_id: str, report: AnalysisReport) -> dict[str, Any]:
        self._save_job_report(job_id, report, status="running", partial=True)
        return self.get_job(job_id)

    def complete_job(self, job_id: str, report: AnalysisReport) -> dict[str, Any]:
        self._save_job_report(job_id, report, status="completed", partial=False)
        return self.get_job(job_id)

    def _save_job_report(
        self,
        job_id: str,
        report: AnalysisReport,
        *,
        status: str,
        partial: bool,
    ) -> None:
        with self._connect() as connection:
            connection.execute(
                """
                UPDATE analysis_jobs
                SET status = ?, total_records = ?, total_flows = ?, error = NULL,
                    analysis_detail_json = ?, updated_at = CURRENT_TIMESTAMP
                WHERE id = ?
                """,
                (status, report.total_records, report.total_flows, _json(_analysis_detail(report, partial=partial)), job_id),
            )

            existing_alert_rows = connection.execute(
                "SELECT id, flow_id FROM anomaly_alerts WHERE job_id = ? ORDER BY created_at",
                (job_id,),
            ).fetchall()
            alert_ids: dict[str, str] = {}
            duplicate_alert_ids: list[str] = []
            for row in existing_alert_rows:
                if row["flow_id"] in alert_ids:
                    duplicate_alert_ids.append(row["id"])
                else:
                    alert_ids[row["flow_id"]] = row["id"]
            current_alert_keys = {alert.flow.flow_id for alert in report.alerts}
            stale_alert_ids = [
                row["id"]
                for row in existing_alert_rows
                if row["flow_id"] not in current_alert_keys
            ]
            for alert_id in {*stale_alert_ids, *duplicate_alert_ids}:
                connection.execute("DELETE FROM anomaly_alerts WHERE id = ?", (alert_id,))

            for alert in report.alerts:
                alert_id = alert_ids.get(alert.flow.flow_id)
                values = _alert_values(alert)
                if alert_id:
                    connection.execute(
                        """
                        UPDATE anomaly_alerts
                        SET severity = ?, score = ?, flow_json = ?, anomaly_json = ?, explanation_json = ?
                        WHERE id = ?
                        """,
                        (*values, alert_id),
                    )
                else:
                    connection.execute(
                        """
                        INSERT INTO anomaly_alerts
                        (id, job_id, flow_id, severity, score, flow_json, anomaly_json, explanation_json)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (str(uuid4()), job_id, alert.flow.flow_id, *values),
                    )

            existing_finding_rows = connection.execute(
                "SELECT * FROM zeek_findings WHERE job_id = ? ORDER BY created_at",
                (job_id,),
            ).fetchall()
            finding_ids = {_finding_row_key(row): row["id"] for row in existing_finding_rows}
            current_finding_keys = {_finding_key(finding) for finding in report.zeek_findings}
            for row in existing_finding_rows:
                if _finding_row_key(row) not in current_finding_keys:
                    connection.execute("DELETE FROM zeek_findings WHERE id = ?", (row["id"],))
            for finding in report.zeek_findings:
                if _finding_key(finding) not in finding_ids:
                    connection.execute(
                        """
                        INSERT INTO zeek_findings
                        (id, job_id, log_type, name, source, ts, uid, notice, severity, record_json)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        _finding_values(job_id, finding),
                    )

    def fail_job(self, job_id: str, error: str) -> dict[str, Any]:
        self._update_job(job_id, status="failed", error=error)
        return self.get_job(job_id)

    def get_job(self, job_id: str) -> dict[str, Any]:
        with self._connect() as connection:
            row = connection.execute("SELECT * FROM analysis_jobs WHERE id = ?", (job_id,)).fetchone()
        if row is None:
            raise KeyError(f"Job not found: {job_id}")
        return _decode_job(dict(row))

    def get_job_detail(self, job_id: str) -> dict[str, Any]:
        with self._connect() as connection:
            job_row = connection.execute("SELECT * FROM analysis_jobs WHERE id = ?", (job_id,)).fetchone()
            alert_rows = connection.execute(
                "SELECT * FROM anomaly_alerts WHERE job_id = ? ORDER BY created_at DESC",
                (job_id,),
            ).fetchall()
            finding_rows = connection.execute(
                "SELECT * FROM zeek_findings WHERE job_id = ? ORDER BY created_at DESC",
                (job_id,),
            ).fetchall()
        if job_row is None:
            raise KeyError(f"Job not found: {job_id}")
        job = _decode_job(dict(job_row), include_detail=True)
        analysis_detail = job.pop("analysis_detail")
        return {
            **job,
            "alerts": [_decode_alert(dict(row)) for row in alert_rows],
            "zeek_findings": [_decode_finding(dict(row)) for row in finding_rows],
            "analysis_detail": analysis_detail,
        }

    def list_jobs(self, limit: int = 50, offset: int = 0) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM analysis_jobs ORDER BY created_at DESC LIMIT ? OFFSET ?",
                (limit, offset),
            ).fetchall()
        return [_decode_job(dict(row)) for row in rows]

    def list_alerts(self, limit: int = 50, offset: int = 0) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM anomaly_alerts ORDER BY created_at DESC LIMIT ? OFFSET ?",
                (limit, offset),
            ).fetchall()
        return [_decode_alert(dict(row)) for row in rows]

    def list_zeek_findings(self, limit: int = 50, offset: int = 0) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM zeek_findings ORDER BY created_at DESC LIMIT ? OFFSET ?",
                (limit, offset),
            ).fetchall()
        return [_decode_finding(dict(row)) for row in rows]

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
            zeek_findings = connection.execute("SELECT COUNT(*) FROM zeek_findings").fetchone()[0]
            live_monitors = connection.execute("SELECT COUNT(*) FROM live_monitor_sessions").fetchone()[0]
            active_monitors = connection.execute(
                "SELECT COUNT(*) FROM live_monitor_sessions WHERE status IN ('running', 'stopping')"
            ).fetchone()[0]
        return {
            "pcaps": pcap_count,
            "jobs": job_count,
            "active_jobs": active_jobs,
            "failed_jobs": failed_jobs,
            "alerts": alert_count,
            "critical_alerts": critical_alerts,
            "zeek_findings": zeek_findings,
            "live_monitors": live_monitors,
            "active_monitors": active_monitors,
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


def _json(value: Any) -> str:
    return json.dumps(value, sort_keys=True)


def _finding_values(job_id: str, finding: ZeekFinding) -> tuple[Any, ...]:
    return (
        str(uuid4()),
        job_id,
        finding.log_type,
        finding.name,
        finding.source,
        finding.timestamp,
        finding.uid,
        1 if finding.notice else 0,
        finding.severity,
        _json(asdict(finding.record)),
    )


def _alert_values(alert: Alert) -> tuple[Any, ...]:
    return (
        alert.anomaly.severity,
        alert.anomaly.score,
        _json(asdict(alert.flow)),
        _json(asdict(alert.anomaly)),
        _json(asdict(alert.explanation)) if alert.explanation else None,
    )


def _finding_key(finding: ZeekFinding) -> tuple[Any, ...]:
    return (finding.log_type, finding.name, finding.source, finding.timestamp, finding.uid)


def _finding_row_key(row: sqlite3.Row) -> tuple[Any, ...]:
    return (row["log_type"], row["name"], row["source"], row["ts"], row["uid"])


def _ensure_job_schema(connection: sqlite3.Connection) -> None:
    columns = {row["name"]: row for row in connection.execute("PRAGMA table_info(analysis_jobs)").fetchall()}
    pcap_column = columns.get("pcap_id")
    if pcap_column is not None and pcap_column["notnull"] == 1:
        _rebuild_jobs_with_nullable_pcap(connection)
        columns = {row["name"]: row for row in connection.execute("PRAGMA table_info(analysis_jobs)").fetchall()}
    additions = {
        "input_kind": "TEXT NOT NULL DEFAULT 'pcap'",
        "input_location": "TEXT NOT NULL DEFAULT ''",
        "display_name": "TEXT NOT NULL DEFAULT ''",
        "input_metadata_json": "TEXT",
        "analysis_detail_json": "TEXT",
    }
    for name, definition in additions.items():
        if name not in columns:
            connection.execute(f"ALTER TABLE analysis_jobs ADD COLUMN {name} {definition}")
    connection.execute(
        """
        UPDATE analysis_jobs
        SET input_kind = 'pcap',
            input_location = COALESCE(NULLIF(input_location, ''), pcap_id),
            display_name = COALESCE(NULLIF(display_name, ''), pcap_id),
            input_metadata_json = COALESCE(input_metadata_json, '{}')
        WHERE input_kind IS NULL OR input_kind = ''
        """
    )


def _rebuild_jobs_with_nullable_pcap(connection: sqlite3.Connection) -> None:
    connection.executescript(
        """
        CREATE TABLE IF NOT EXISTS analysis_jobs_new (
            id TEXT PRIMARY KEY,
            pcap_id TEXT,
            input_kind TEXT NOT NULL DEFAULT 'pcap',
            input_location TEXT NOT NULL DEFAULT '',
            display_name TEXT NOT NULL DEFAULT '',
            input_metadata_json TEXT,
            analysis_detail_json TEXT,
            status TEXT NOT NULL,
            error TEXT,
            total_records INTEGER NOT NULL DEFAULT 0,
            total_flows INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (pcap_id) REFERENCES pcaps(id)
        );

        INSERT INTO analysis_jobs_new
        (id, pcap_id, input_kind, input_location, display_name, input_metadata_json, analysis_detail_json, status, error,
         total_records, total_flows, created_at, updated_at)
        SELECT id, pcap_id, 'pcap', pcap_id, pcap_id, '{}', NULL, status, error,
               total_records, total_flows, created_at, updated_at
        FROM analysis_jobs;

        DROP TABLE analysis_jobs;
        ALTER TABLE analysis_jobs_new RENAME TO analysis_jobs;
        """
    )


def _decode_job(row: dict[str, Any], *, include_detail: bool = False) -> dict[str, Any]:
    metadata = row.pop("input_metadata_json", None)
    detail = row.pop("analysis_detail_json", None)
    row["input_metadata"] = json.loads(metadata) if metadata else {}
    if include_detail:
        row["analysis_detail"] = json.loads(detail) if detail else _empty_analysis_detail()
    if "input_kind" not in row or not row["input_kind"]:
        row["input_kind"] = "pcap"
    return row


def _decode_alert(row: dict[str, Any]) -> dict[str, Any]:
    row["flow"] = json.loads(row.pop("flow_json"))
    row["anomaly"] = json.loads(row.pop("anomaly_json"))
    explanation = row.pop("explanation_json")
    row["explanation"] = json.loads(explanation) if explanation else None
    return row


def _decode_finding(row: dict[str, Any]) -> dict[str, Any]:
    row["timestamp"] = row.pop("ts")
    row["notice"] = bool(row["notice"])
    row["record"] = json.loads(row.pop("record_json"))
    return row


def _analysis_detail(report: AnalysisReport, *, partial: bool = False) -> dict[str, Any]:
    return {
        "input": {
            "kind": report.input.kind,
            "location": str(report.input.location),
            "display_name": report.input.display_name,
            "metadata": report.input.metadata,
        },
        "zeek_logs": list(report.zeek_logs),
        "zeek_records": [asdict(record) for record in report.zeek_records],
        "zeek_findings": [asdict(finding) for finding in report.zeek_findings],
        "flow_features": [asdict(feature) for feature in report.flow_features],
        "host_window_features": [feature.model_dump() for feature in report.host_window_features],
        "alert_count": len(report.alerts),
        "finding_count": len(report.zeek_findings),
        "is_partial": partial,
    }


def _empty_analysis_detail() -> dict[str, Any]:
    return {
        "input": None,
        "zeek_logs": [],
        "zeek_records": [],
        "zeek_findings": [],
        "flow_features": [],
        "host_window_features": [],
        "alert_count": 0,
        "finding_count": 0,
        "is_partial": False,
    }
