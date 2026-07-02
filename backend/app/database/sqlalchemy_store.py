from __future__ import annotations

import json
import time
from dataclasses import asdict
from pathlib import Path
from typing import Any
from uuid import uuid4

from sqlalchemy import DateTime, Float, ForeignKey, Integer, String, Text, create_engine, func, select
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, sessionmaker

from backend.app.core.config import db_init_retries, db_max_overflow, db_pool_size
from backend.app.schemas.network import AnalysisReport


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
    pcap_id: Mapped[str] = mapped_column(String(36), ForeignKey("pcaps.id"), nullable=False)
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
        self._create_schema_with_retry()

    def _create_schema_with_retry(self) -> None:
        retries = db_init_retries()
        for attempt in range(retries):
            try:
                Base.metadata.create_all(self.engine)
                return
            except OperationalError:
                if attempt == retries - 1:
                    raise
                time.sleep(1)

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
        job = AnalysisJobRow(id=str(uuid4()), pcap_id=pcap_id, status="queued")
        with self.session_factory() as session:
            session.add(job)
            session.commit()
        return self.get_job(job.id)

    def mark_job_running(self, job_id: str) -> None:
        self._update_job(job_id, status="running")

    def complete_job(self, job_id: str, report: AnalysisReport) -> dict[str, Any]:
        with self.session_factory() as session:
            job = _get_job_row(session, job_id)
            job.status = "completed"
            job.error = None
            job.total_records = report.total_records
            job.total_flows = report.total_flows
            for alert in report.alerts:
                session.add(
                    AnomalyAlertRow(
                        id=str(uuid4()),
                        job_id=job_id,
                        flow_id=alert.flow.flow_id,
                        severity=alert.anomaly.severity,
                        score=alert.anomaly.score,
                        flow_json=_json(asdict(alert.flow)),
                        anomaly_json=_json(asdict(alert.anomaly)),
                        explanation_json=_json(asdict(alert.explanation)) if alert.explanation else None,
                    )
                )
            session.commit()
        return self.get_job(job_id)

    def fail_job(self, job_id: str, error: str) -> dict[str, Any]:
        self._update_job(job_id, status="failed", error=error)
        return self.get_job(job_id)

    def get_job(self, job_id: str) -> dict[str, Any]:
        with self.session_factory() as session:
            row = session.get(AnalysisJobRow, job_id)
        if row is None:
            raise KeyError(f"Job not found: {job_id}")
        return _job_dict(row)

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
        return {
            "pcaps": pcap_count,
            "jobs": job_count,
            "active_jobs": active_jobs,
            "failed_jobs": failed_jobs,
            "alerts": alert_count,
            "critical_alerts": critical_alerts,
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


def _json(value: dict[str, Any]) -> str:
    return json.dumps(value, sort_keys=True)


def _pcap_dict(row: PcapRow) -> dict[str, Any]:
    return {"id": row.id, "filename": row.filename, "path": row.path, "created_at": str(row.created_at)}


def _job_dict(row: AnalysisJobRow) -> dict[str, Any]:
    return {
        "id": row.id,
        "pcap_id": row.pcap_id,
        "status": row.status,
        "error": row.error,
        "total_records": row.total_records,
        "total_flows": row.total_flows,
        "created_at": str(row.created_at),
        "updated_at": str(row.updated_at),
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
