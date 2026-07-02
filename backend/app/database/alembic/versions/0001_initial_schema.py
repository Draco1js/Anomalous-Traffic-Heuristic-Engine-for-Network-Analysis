"""initial schema

Revision ID: 0001_initial_schema
Revises:
Create Date: 2026-07-02 00:00:00
"""
from __future__ import annotations

from alembic import op
import sqlalchemy as sa

revision = "0001_initial_schema"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    inspector = sa.inspect(op.get_bind())
    tables = set(inspector.get_table_names())

    if "pcaps" not in tables:
        op.create_table(
            "pcaps",
            sa.Column("id", sa.String(length=36), primary_key=True),
            sa.Column("filename", sa.String(length=255), nullable=False),
            sa.Column("path", sa.Text(), nullable=False),
            sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        )
    _create_index_if_missing(inspector, "ix_pcaps_created_at", "pcaps", ["created_at"])

    if "analysis_jobs" not in tables:
        op.create_table(
            "analysis_jobs",
            sa.Column("id", sa.String(length=36), primary_key=True),
            sa.Column("pcap_id", sa.String(length=36), sa.ForeignKey("pcaps.id"), nullable=False),
            sa.Column("status", sa.String(length=32), nullable=False),
            sa.Column("error", sa.Text(), nullable=True),
            sa.Column("total_records", sa.Integer(), server_default="0", nullable=False),
            sa.Column("total_flows", sa.Integer(), server_default="0", nullable=False),
            sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        )
    _create_index_if_missing(inspector, "ix_analysis_jobs_created_at", "analysis_jobs", ["created_at"])
    _create_index_if_missing(inspector, "ix_analysis_jobs_pcap_id", "analysis_jobs", ["pcap_id"])
    _create_index_if_missing(inspector, "ix_analysis_jobs_status", "analysis_jobs", ["status"])

    if "anomaly_alerts" not in tables:
        op.create_table(
            "anomaly_alerts",
            sa.Column("id", sa.String(length=36), primary_key=True),
            sa.Column("job_id", sa.String(length=36), sa.ForeignKey("analysis_jobs.id"), nullable=False),
            sa.Column("flow_id", sa.String(length=255), nullable=False),
            sa.Column("severity", sa.String(length=32), nullable=False),
            sa.Column("score", sa.Float(), nullable=False),
            sa.Column("flow_json", sa.Text(), nullable=False),
            sa.Column("anomaly_json", sa.Text(), nullable=False),
            sa.Column("explanation_json", sa.Text(), nullable=True),
            sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        )
    _create_index_if_missing(inspector, "ix_anomaly_alerts_created_at", "anomaly_alerts", ["created_at"])
    _create_index_if_missing(inspector, "ix_anomaly_alerts_job_id", "anomaly_alerts", ["job_id"])
    _create_index_if_missing(inspector, "ix_anomaly_alerts_severity", "anomaly_alerts", ["severity"])


def downgrade() -> None:
    op.drop_index("ix_anomaly_alerts_severity", table_name="anomaly_alerts")
    op.drop_index("ix_anomaly_alerts_job_id", table_name="anomaly_alerts")
    op.drop_index("ix_anomaly_alerts_created_at", table_name="anomaly_alerts")
    op.drop_table("anomaly_alerts")

    op.drop_index("ix_analysis_jobs_status", table_name="analysis_jobs")
    op.drop_index("ix_analysis_jobs_pcap_id", table_name="analysis_jobs")
    op.drop_index("ix_analysis_jobs_created_at", table_name="analysis_jobs")
    op.drop_table("analysis_jobs")

    op.drop_index("ix_pcaps_created_at", table_name="pcaps")
    op.drop_table("pcaps")


def _create_index_if_missing(inspector, index_name: str, table_name: str, columns: list[str]) -> None:
    index_names = {index["name"] for index in inspector.get_indexes(table_name)}
    if index_name not in index_names:
        op.create_index(index_name, table_name, columns)
