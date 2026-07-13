"""persist live monitor sessions

Revision ID: 0005_live_monitor_sessions
Revises: 0004_zeek_findings
Create Date: 2026-07-13 00:00:00
"""
from __future__ import annotations

from alembic import op
import sqlalchemy as sa

revision = "0005_live_monitor_sessions"
down_revision = "0004_zeek_findings"
branch_labels = None
depends_on = None


def upgrade() -> None:
    inspector = sa.inspect(op.get_bind())
    tables = set(inspector.get_table_names())
    if "live_monitor_sessions" not in tables:
        op.create_table(
            "live_monitor_sessions",
            sa.Column("id", sa.String(length=36), primary_key=True),
            sa.Column("interface", sa.String(length=255), nullable=False),
            sa.Column("segment_seconds", sa.Integer(), nullable=False),
            sa.Column("max_segments", sa.Integer(), nullable=True),
            sa.Column("status", sa.String(length=32), nullable=False),
            sa.Column("error", sa.Text(), nullable=True),
            sa.Column("jobs_started", sa.Integer(), server_default="0", nullable=False),
            sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
            sa.Column("stopped_at", sa.DateTime(timezone=True), nullable=True),
        )
    _create_index_if_missing(inspector, "ix_live_monitor_sessions_created_at", "live_monitor_sessions", ["created_at"])
    _create_index_if_missing(inspector, "ix_live_monitor_sessions_interface", "live_monitor_sessions", ["interface"])
    _create_index_if_missing(inspector, "ix_live_monitor_sessions_status", "live_monitor_sessions", ["status"])


def downgrade() -> None:
    op.drop_index("ix_live_monitor_sessions_status", table_name="live_monitor_sessions")
    op.drop_index("ix_live_monitor_sessions_interface", table_name="live_monitor_sessions")
    op.drop_index("ix_live_monitor_sessions_created_at", table_name="live_monitor_sessions")
    op.drop_table("live_monitor_sessions")


def _create_index_if_missing(inspector, index_name: str, table_name: str, columns: list[str]) -> None:
    index_names = {index["name"] for index in inspector.get_indexes(table_name)}
    if index_name not in index_names:
        op.create_index(index_name, table_name, columns)
