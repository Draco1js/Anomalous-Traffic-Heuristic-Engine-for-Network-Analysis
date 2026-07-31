from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path
from typing import Any
from uuid import uuid4

from sqlalchemy import DateTime, Float, ForeignKey, Integer, String, Text, create_engine, func, select, update
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, sessionmaker

from backend.app.core.config import db_max_overflow, db_pool_size
from backend.app.database.migrate import run_migrations
from backend.app.schemas.network import AnalysisReport, ZeekFinding


class Base(DeclarativeBase):
    pass


class PcapRow(Base):
    __tablename__ = "pcaps"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    filename: Mapped[str] = mapped_column(String(255), nullable=False)
    path: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[Any] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)


class AnalysisJobRow(Base):
    __tablename__ = "analysis_jobs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    pcap_id: Mapped[str | None] = mapped_column(String(36), ForeignKey("pcaps.id"), nullable=True)
    input_kind: Mapped[str] = mapped_column(String(32), default="pcap", nullable=False)
    input_location: Mapped[str] = mapped_column(Text, default="", nullable=False)
    display_name: Mapped[str] = mapped_column(Text, default="", nullable=False)
    input_metadata_json: Mapped[str | None] = mapped_column(Text)
    analysis_detail_json: Mapped[str | None] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    error: Mapped[str | None] = mapped_column(Text)
    total_records: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    total_flows: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    created_at: Mapped[Any] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    updated_at: Mapped[Any] = mapped_column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False)


class AnomalyAlertRow(Base):
    __tablename__ = "anomaly_alerts"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    job_id: Mapped[str] = mapped_column(String(36), ForeignKey("analysis_jobs.id"), nullable=False)
    flow_id: Mapped[str] = mapped_column(String(255), nullable=False)
    severity: Mapped[str] = mapped_column(String(32), nullable=False)
    score: Mapped[float] = mapped_column(Float, nullable=False)
    flow_json: Mapped[str] = mapped_column(Text, nullable=False)
    anomaly_json: Mapped[str] = mapped_column(Text, nullable=False)
    explanation_json: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[Any] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)


class ZeekFindingRow(Base):
    __tablename__ = "zeek_findings"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    job_id: Mapped[str] = mapped_column(String(36), ForeignKey("analysis_jobs.id"), nullable=False)
    log_type: Mapped[str] = mapped_column(String(32), nullable=False)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    source: Mapped[str] = mapped_column(String(255), nullable=False)
    ts: Mapped[float | None] = mapped_column(Float)
    uid: Mapped[str | None] = mapped_column(String(255))
    notice: Mapped[int] = mapped_column(Integer, nullable=False)
    severity: Mapped[str] = mapped_column(String(32), nullable=False)
    record_json: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[Any] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)


class LiveMonitorSessionRow(Base):
    __tablename__ = "live_monitor_sessions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    interface: Mapped[str] = mapped_column(String(255), nullable=False)
    segment_seconds: Mapped[int] = mapped_column(Integer, nullable=False)
    max_segments: Mapped[int | None] = mapped_column(Integer)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    error: Mapped[str | None] = mapped_column(Text)
    jobs_started: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    created_at: Mapped[Any] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    updated_at: Mapped[Any] = mapped_column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False)
    stopped_at: Mapped[Any | None] = mapped_column(DateTime(timezone=True))


class SQLAlchemyStore:
    def __init__(self, url: str) -> None:
        if url.startswith("sqlite"):
            self.engine = create_engine(url, future=True, connect_args={"check_same_thread": False})
        else:
            self.engine = create_engine(
                url,
                future=True,
                pool_pre_ping=True,
                pool_size=db_pool_size(),
                max_overflow=db_max_overflow(),
                pool_recycle=1800,
            )
        self.session_factory = sessionmaker(self.engine, expire_on_commit=False, future=True)
        run_migrations(url)

    def create_pcap(self, filename: str, path: Path) -> dict[str, Any]:
        pcap = PcapRow(id=str(uuid4()), filename=filename, path=str(path))
        with self.session_factory() as session:
            session.add(pcap)
            session.commit()
        return self.get_pcap(pcap.id)

    def list_pcaps(self, limit: int = 50, offset: int = 0) -> list[dict[str, Any]]:
        with self.session_factory() as session:
            rows = session.scalars(select(PcapRow).order_by(PcapRow.created_at.desc()).limit(limit).offset(offset)).all()
        return [_pcap_dict(row) for row in rows]

    def get_pcap(self, pcap_id: str) -> dict[str, Any]:
        with self.session_factory() as session:
            row = session.get(PcapRow, pcap_id)
        if row is None:
            raise KeyError(f"PCAP not found: {pcap_id}")
        return _pcap_dict(row)

    def create_job(self, pcap_id: str) -> dict[str, Any]:
        pcap = self.get_pcap(pcap_id)
        job = AnalysisJobRow(
            id=str(uuid4()),
            pcap_id=pcap_id,
            input_kind="pcap",
            input_location=pcap["path"],
            display_name=pcap["filename"],
            input_metadata_json=_json({}),
            status="queued",
        )
        with self.session_factory() as session:
            session.add(job)
            session.commit()
        return self.get_job(job.id)

    def create_live_job(self, interface: str, duration_seconds: int, monitor_session_id: str | None = None) -> dict[str, Any]:
        metadata = {"interface": interface, "duration_seconds": duration_seconds}
        if monitor_session_id:
            metadata["monitor_session_id"] = monitor_session_id
        job = AnalysisJobRow(
            id=str(uuid4()),
            pcap_id=None,
            input_kind="live_zeek",
            input_location=interface,
            display_name=f"live:{interface}",
            input_metadata_json=_json(metadata),
            status="queued",
        )
        with self.session_factory() as session:
            session.add(job)
            if monitor_session_id:
                monitor = session.get(LiveMonitorSessionRow, monitor_session_id)
                if monitor is not None:
                    monitor.jobs_started += 1
            session.commit()
        return self.get_job(job.id)

    def create_live_monitor(self, interface: str, segment_seconds: int, max_segments: int | None = None) -> dict[str, Any]:
        monitor = LiveMonitorSessionRow(
            id=str(uuid4()),
            interface=interface,
            segment_seconds=segment_seconds,
            max_segments=max_segments,
            status="running",
        )
        with self.session_factory() as session:
            session.add(monitor)
            session.commit()
        return self.get_live_monitor(monitor.id)

    def list_live_monitors(self, limit: int = 50, offset: int = 0) -> list[dict[str, Any]]:
        with self.session_factory() as session:
            rows = session.scalars(
                select(LiveMonitorSessionRow).order_by(LiveMonitorSessionRow.created_at.desc()).limit(limit).offset(offset)
            ).all()
        return [_live_monitor_dict(row) for row in rows]

    def get_live_monitor(self, monitor_id: str) -> dict[str, Any]:
        with self.session_factory() as session:
            row = session.get(LiveMonitorSessionRow, monitor_id)
        if row is None:
            raise KeyError(f"Live monitor not found: {monitor_id}")
        return _live_monitor_dict(row)

    def request_stop_live_monitor(self, monitor_id: str) -> dict[str, Any]:
        with self.session_factory() as session:
            monitor = _get_live_monitor_row(session, monitor_id)
            if monitor.status == "running":
                monitor.status = "stopping"
            session.commit()
        return self.get_live_monitor(monitor_id)

    def mark_live_monitor_stopped(self, monitor_id: str) -> dict[str, Any]:
        with self.session_factory() as session:
            monitor = _get_live_monitor_row(session, monitor_id)
            monitor.status = "stopped"
            monitor.stopped_at = func.now()
            session.commit()
        return self.get_live_monitor(monitor_id)

    def mark_active_live_monitors_stopped(self) -> int:
        with self.session_factory() as session:
            result = session.execute(
                update(LiveMonitorSessionRow)
                .where(LiveMonitorSessionRow.status.in_(("running", "stopping")))
                .values(status="stopped", updated_at=func.now(), stopped_at=func.now())
            )
            session.commit()
        return result.rowcount

    def fail_live_monitor(self, monitor_id: str, error: str) -> dict[str, Any]:
        with self.session_factory() as session:
            monitor = _get_live_monitor_row(session, monitor_id)
            monitor.status = "failed"
            monitor.error = error
            monitor.stopped_at = func.now()
            session.commit()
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
        with self.session_factory() as session:
            job = _get_job_row(session, job_id)
            job.status = status
            job.error = None
            job.total_records = report.total_records
            job.total_flows = report.total_flows
            job.analysis_detail_json = _json(_analysis_detail(report, partial=partial))

            existing_alerts = session.scalars(
                select(AnomalyAlertRow).where(AnomalyAlertRow.job_id == job_id).order_by(AnomalyAlertRow.created_at)
            ).all()
            alert_rows: dict[str, AnomalyAlertRow] = {}
            for row in existing_alerts:
                if row.flow_id in alert_rows:
                    session.delete(row)
                else:
                    alert_rows[row.flow_id] = row
            current_alert_keys = {alert.flow.flow_id for alert in report.alerts}
            for flow_id, row in alert_rows.items():
                if flow_id not in current_alert_keys:
                    session.delete(row)

            for alert in report.alerts:
                row = alert_rows.get(alert.flow.flow_id)
                if row is None:
                    row = AnomalyAlertRow(
                        id=str(uuid4()),
                        job_id=job_id,
                        flow_id=alert.flow.flow_id,
                    )
                    session.add(row)
                row.severity = alert.anomaly.severity
                row.score = alert.anomaly.score
                row.flow_json = _json(asdict(alert.flow))
                row.anomaly_json = _json(asdict(alert.anomaly))
                row.explanation_json = _json(asdict(alert.explanation)) if alert.explanation else None

            existing_findings = session.scalars(
                select(ZeekFindingRow).where(ZeekFindingRow.job_id == job_id).order_by(ZeekFindingRow.created_at)
            ).all()
            finding_rows = {_finding_row_key(row): row for row in existing_findings}
            current_finding_keys = {_finding_key(finding) for finding in report.zeek_findings}
            for key, row in finding_rows.items():
                if key not in current_finding_keys:
                    session.delete(row)
            for finding in report.zeek_findings:
                if _finding_key(finding) not in finding_rows:
                    session.add(_finding_row(job_id, finding))
            session.commit()

    def fail_job(self, job_id: str, error: str) -> dict[str, Any]:
        self._update_job(job_id, status="failed", error=error)
        return self.get_job(job_id)

    def get_job(self, job_id: str) -> dict[str, Any]:
        with self.session_factory() as session:
            row = session.get(AnalysisJobRow, job_id)
        if row is None:
            raise KeyError(f"Job not found: {job_id}")
        return _job_dict(row)

    def get_job_detail(self, job_id: str) -> dict[str, Any]:
        with self.session_factory() as session:
            job = session.get(AnalysisJobRow, job_id)
            if job is None:
                raise KeyError(f"Job not found: {job_id}")
            alerts = session.scalars(
                select(AnomalyAlertRow).where(AnomalyAlertRow.job_id == job_id).order_by(AnomalyAlertRow.created_at.desc())
            ).all()
            findings = session.scalars(
                select(ZeekFindingRow).where(ZeekFindingRow.job_id == job_id).order_by(ZeekFindingRow.created_at.desc())
            ).all()
            job_detail = _job_dict(job, include_detail=True)
        analysis_detail = job_detail.pop("analysis_detail")
        return {
            **job_detail,
            "alerts": [_alert_dict(alert) for alert in alerts],
            "zeek_findings": [_finding_dict(finding) for finding in findings],
            "analysis_detail": analysis_detail,
        }

    def list_jobs(self, limit: int = 50, offset: int = 0) -> list[dict[str, Any]]:
        with self.session_factory() as session:
            rows = session.scalars(
                select(AnalysisJobRow).order_by(AnalysisJobRow.created_at.desc()).limit(limit).offset(offset)
            ).all()
        return [_job_dict(row) for row in rows]

    def list_alerts(self, limit: int = 50, offset: int = 0) -> list[dict[str, Any]]:
        with self.session_factory() as session:
            rows = session.scalars(
                select(AnomalyAlertRow).order_by(AnomalyAlertRow.created_at.desc()).limit(limit).offset(offset)
            ).all()
        return [_alert_dict(row) for row in rows]

    def list_zeek_findings(self, limit: int = 50, offset: int = 0) -> list[dict[str, Any]]:
        with self.session_factory() as session:
            rows = session.scalars(
                select(ZeekFindingRow).order_by(ZeekFindingRow.created_at.desc()).limit(limit).offset(offset)
            ).all()
        return [_finding_dict(row) for row in rows]

    def get_alert(self, alert_id: str) -> dict[str, Any]:
        with self.session_factory() as session:
            row = session.get(AnomalyAlertRow, alert_id)
        if row is None:
            raise KeyError(f"Alert not found: {alert_id}")
        return _alert_dict(row)

    def metrics_summary(self) -> dict[str, Any]:
        with self.session_factory() as session:
            pcap_count = session.scalar(select(func.count()).select_from(PcapRow)) or 0
            job_count = session.scalar(select(func.count()).select_from(AnalysisJobRow)) or 0
            active_jobs = (
                session.scalar(
                    select(func.count())
                    .select_from(AnalysisJobRow)
                    .where(AnalysisJobRow.status.in_(("queued", "running")))
                )
                or 0
            )
            failed_jobs = (
                session.scalar(select(func.count()).select_from(AnalysisJobRow).where(AnalysisJobRow.status == "failed"))
                or 0
            )
            alert_count = session.scalar(select(func.count()).select_from(AnomalyAlertRow)) or 0
            critical_alerts = (
                session.scalar(select(func.count()).select_from(AnomalyAlertRow).where(AnomalyAlertRow.severity == "critical"))
                or 0
            )
            zeek_findings = session.scalar(select(func.count()).select_from(ZeekFindingRow)) or 0
            live_monitors = session.scalar(select(func.count()).select_from(LiveMonitorSessionRow)) or 0
            active_monitors = (
                session.scalar(
                    select(func.count())
                    .select_from(LiveMonitorSessionRow)
                    .where(LiveMonitorSessionRow.status.in_(("running", "stopping")))
                )
                or 0
            )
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
        with self.session_factory() as session:
            job = _get_job_row(session, job_id)
            for key, value in fields.items():
                setattr(job, key, value)
            session.commit()


def _get_job_row(session: Session, job_id: str) -> AnalysisJobRow:
    job = session.get(AnalysisJobRow, job_id)
    if job is None:
        raise KeyError(f"Job not found: {job_id}")
    return job


def _get_live_monitor_row(session: Session, monitor_id: str) -> LiveMonitorSessionRow:
    monitor = session.get(LiveMonitorSessionRow, monitor_id)
    if monitor is None:
        raise KeyError(f"Live monitor not found: {monitor_id}")
    return monitor


def _json(value: Any) -> str:
    return json.dumps(value, sort_keys=True)


def _finding_row(job_id: str, finding: ZeekFinding) -> ZeekFindingRow:
    return ZeekFindingRow(
        id=str(uuid4()),
        job_id=job_id,
        log_type=finding.log_type,
        name=finding.name,
        source=finding.source,
        ts=finding.timestamp,
        uid=finding.uid,
        notice=1 if finding.notice else 0,
        severity=finding.severity,
        record_json=_json(asdict(finding.record)),
    )


def _finding_key(finding: ZeekFinding) -> tuple[Any, ...]:
    return (finding.log_type, finding.name, finding.source, finding.timestamp, finding.uid)


def _finding_row_key(row: ZeekFindingRow) -> tuple[Any, ...]:
    return (row.log_type, row.name, row.source, row.ts, row.uid)


def _pcap_dict(row: PcapRow) -> dict[str, Any]:
    return {"id": row.id, "filename": row.filename, "path": row.path, "created_at": str(row.created_at)}


def _job_dict(row: AnalysisJobRow, *, include_detail: bool = False) -> dict[str, Any]:
    payload = {
        "id": row.id,
        "pcap_id": row.pcap_id,
        "input_kind": row.input_kind,
        "input_location": row.input_location,
        "display_name": row.display_name,
        "input_metadata": json.loads(row.input_metadata_json) if row.input_metadata_json else {},
        "status": row.status,
        "error": row.error,
        "total_records": row.total_records,
        "total_flows": row.total_flows,
        "created_at": str(row.created_at),
        "updated_at": str(row.updated_at),
    }
    if include_detail:
        payload["analysis_detail"] = json.loads(row.analysis_detail_json) if row.analysis_detail_json else _empty_analysis_detail()
    return payload


def _live_monitor_dict(row: LiveMonitorSessionRow) -> dict[str, Any]:
    return {
        "id": row.id,
        "interface": row.interface,
        "segment_seconds": row.segment_seconds,
        "max_segments": row.max_segments,
        "status": row.status,
        "error": row.error,
        "jobs_started": row.jobs_started,
        "created_at": str(row.created_at),
        "updated_at": str(row.updated_at),
        "stopped_at": str(row.stopped_at) if row.stopped_at else None,
    }


def _alert_dict(row: AnomalyAlertRow) -> dict[str, Any]:
    return {
        "id": row.id,
        "job_id": row.job_id,
        "flow_id": row.flow_id,
        "severity": row.severity,
        "score": row.score,
        "flow": json.loads(row.flow_json),
        "anomaly": json.loads(row.anomaly_json),
        "explanation": json.loads(row.explanation_json) if row.explanation_json else None,
        "created_at": str(row.created_at),
    }


def _finding_dict(row: ZeekFindingRow) -> dict[str, Any]:
    return {
        "id": row.id,
        "job_id": row.job_id,
        "log_type": row.log_type,
        "name": row.name,
        "source": row.source,
        "timestamp": row.ts,
        "uid": row.uid,
        "notice": bool(row.notice),
        "severity": row.severity,
        "record": json.loads(row.record_json),
        "created_at": str(row.created_at),
    }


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
