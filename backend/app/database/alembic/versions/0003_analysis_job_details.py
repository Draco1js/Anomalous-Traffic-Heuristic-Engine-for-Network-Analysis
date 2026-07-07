"""persist analysis job details

Revision ID: 0003_analysis_job_details
Revises: 0002_live_input_jobs
Create Date: 2026-07-07 00:00:00
"""
from __future__ import annotations

from alembic import op
import sqlalchemy as sa

revision = "0003_analysis_job_details"
down_revision = "0002_live_input_jobs"
branch_labels = None
depends_on = None


def upgrade() -> None:
    inspector = sa.inspect(op.get_bind())
    columns = {column["name"] for column in inspector.get_columns("analysis_jobs")}
    if "analysis_detail_json" not in columns:
        op.add_column("analysis_jobs", sa.Column("analysis_detail_json", sa.Text(), nullable=True))


def downgrade() -> None:
    op.drop_column("analysis_jobs", "analysis_detail_json")
