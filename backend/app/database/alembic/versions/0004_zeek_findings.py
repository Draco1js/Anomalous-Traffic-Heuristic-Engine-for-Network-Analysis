"""persist zeek findings

Revision ID: 0004_zeek_findings
Revises: 0003_analysis_job_details
Create Date: 2026-07-13 00:00:00
"""
from __future__ import annotations

from alembic import op
import sqlalchemy as sa

revision = "0004_zeek_findings"
down_revision = "0003_analysis_job_details"
branch_labels = None
depends_on = None


def upgrade() -> None:
    inspector = sa.inspect(op.get_bind())
    tables = set(inspector.get_table_names())
    if "zeek_findings" not in tables:
        op.create_table(
            "zeek_findings",
            sa.Column("id", sa.String(length=36), primary_key=True),
            sa.Column("job_id", sa.String(length=36), sa.ForeignKey("analysis_jobs.id"), nullable=False),
            sa.Column("log_type", sa.String(length=32), nullable=False),
            sa.Column("name", sa.String(length=255), nullable=False),
            sa.Column("source", sa.String(length=255), nullable=False),
            sa.Column("ts", sa.Float(), nullable=True),
            sa.Column("uid", sa.String(length=255), nullable=True),
            sa.Column("notice", sa.Integer(), nullable=False),
            sa.Column("severity", sa.String(length=32), nullable=False),
            sa.Column("record_json", sa.Text(), nullable=False),
            sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        )
    _create_index_if_missing(inspector, "ix_zeek_findings_created_at", "zeek_findings", ["created_at"])
    _create_index_if_missing(inspector, "ix_zeek_findings_job_id", "zeek_findings", ["job_id"])
    _create_index_if_missing(inspector, "ix_zeek_findings_name", "zeek_findings", ["name"])
    _create_index_if_missing(inspector, "ix_zeek_findings_severity", "zeek_findings", ["severity"])


def downgrade() -> None:
    op.drop_index("ix_zeek_findings_severity", table_name="zeek_findings")
    op.drop_index("ix_zeek_findings_name", table_name="zeek_findings")
    op.drop_index("ix_zeek_findings_job_id", table_name="zeek_findings")
    op.drop_index("ix_zeek_findings_created_at", table_name="zeek_findings")
    op.drop_table("zeek_findings")


def _create_index_if_missing(inspector, index_name: str, table_name: str, columns: list[str]) -> None:
    index_names = {index["name"] for index in inspector.get_indexes(table_name)}
    if index_name not in index_names:
        op.create_index(index_name, table_name, columns)
