from __future__ import annotations

import os

from backend.app.database.factory import create_store
from backend.app.services.jobs import AnalysisJobService


def run_analysis_job(job_id: str, configured_database_url: str | None = None) -> dict:
    if configured_database_url:
        os.environ["DATABASE_URL"] = configured_database_url
    store = create_store()
    return AnalysisJobService(store).execute_job(job_id)
