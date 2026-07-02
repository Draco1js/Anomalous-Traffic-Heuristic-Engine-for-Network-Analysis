from __future__ import annotations

from typing import Protocol

from redis import Redis
from rq import Queue

from backend.app.core.config import database_url, redis_url


class AnalysisQueue(Protocol):
    def enqueue(self, job_id: str) -> str:
        ...


class RQAnalysisQueue:
    def __init__(self, url: str | None = None, queue_name: str = "analysis") -> None:
        self.redis = Redis.from_url(url or redis_url())
        self.queue = Queue(queue_name, connection=self.redis)

    def enqueue(self, job_id: str) -> str:
        queued_job = self.queue.enqueue(
            "backend.app.workers.tasks.run_analysis_job",
            job_id,
            database_url(),
            job_timeout="30m",
            result_ttl=86400,
            failure_ttl=86400,
        )
        return queued_job.id
