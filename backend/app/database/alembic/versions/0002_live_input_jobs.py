"""support live input jobs

Revision ID: 0002_live_input_jobs
Revises: 0001_initial_schema
Create Date: 2026-07-07 00:00:00
"""
from __future__ import annotations

from alembic import op
import sqlalchemy as sa

revision = "0002_live_input_jobs"
down_revision = "0001_initial_schema"
branch_labels = None
depends_on = None


def upgrade() -> None:
    inspector = sa.inspect(op.get_bind())
    columns = {column["name"] for column in inspector.get_columns("analysis_jobs")}
    if "input_kind" not in columns:
        op.add_column("analysis_jobs", sa.Column("input_kind", sa.String(length=32), nullable=False, server_default="pcap"))
    if "input_location" not in columns:
        op.add_column("analysis_jobs", sa.Column("input_location", sa.Text(), nullable=False, server_default=""))
    if "display_name" not in columns:
        op.add_column("analysis_jobs", sa.Column("display_name", sa.Text(), nullable=False, server_default=""))
    if "input_metadata_json" not in columns:
        op.add_column("analysis_jobs", sa.Column("input_metadata_json", sa.Text(), nullable=True))

    bind = op.get_bind()
    bind.execute(
        sa.text(
            """
            UPDATE analysis_jobs
            SET input_kind = 'pcap',
                input_location = COALESCE(NULLIF(input_location, ''), pcap_id),
                display_name = COALESCE(NULLIF(display_name, ''), pcap_id),
                input_metadata_json = COALESCE(input_metadata_json, '{}')
            WHERE input_kind IS NULL OR input_kind = ''
            """
        )
    )
    op.alter_column("analysis_jobs", "pcap_id", existing_type=sa.String(length=36), nullable=True)


def downgrade() -> None:
    op.alter_column("analysis_jobs", "pcap_id", existing_type=sa.String(length=36), nullable=False)
    op.drop_column("analysis_jobs", "input_metadata_json")
    op.drop_column("analysis_jobs", "display_name")
    op.drop_column("analysis_jobs", "input_location")
    op.drop_column("analysis_jobs", "input_kind")
