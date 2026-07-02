from __future__ import annotations

import os


def database_url() -> str | None:
    return os.getenv("DATABASE_URL")


def redis_url() -> str:
    return os.getenv("REDIS_URL", "redis://redis:6379/0")


def queue_mode() -> str:
    return os.getenv("ANALYSIS_QUEUE_MODE", "sync").lower()


def db_init_retries() -> int:
    return int(os.getenv("DB_INIT_RETRIES", "10"))
