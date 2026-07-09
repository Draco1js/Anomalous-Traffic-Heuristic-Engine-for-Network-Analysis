from __future__ import annotations

import os


def app_name() -> str:
    return os.getenv("APP_NAME", "A.T.H.E.N.A.")


def database_url() -> str | None:
    return os.getenv("DATABASE_URL")


def redis_url() -> str:
    return os.getenv("REDIS_URL", "redis://redis:6379/0")


def queue_mode() -> str:
    return os.getenv("ANALYSIS_QUEUE_MODE", "sync").lower()


def db_init_retries() -> int:
    return int(os.getenv("DB_INIT_RETRIES", "10"))


def cors_origins() -> list[str]:
    raw = os.getenv("CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173")
    return [origin.strip() for origin in raw.split(",") if origin.strip()]


def trusted_hosts() -> list[str]:
    raw = os.getenv("TRUSTED_HOSTS", "localhost,127.0.0.1,testserver,backend")
    return [host.strip() for host in raw.split(",") if host.strip()]


def max_upload_bytes() -> int:
    return int(os.getenv("MAX_UPLOAD_BYTES", str(100 * 1024 * 1024)))


def db_pool_size() -> int:
    return int(os.getenv("DB_POOL_SIZE", "10"))


def db_max_overflow() -> int:
    return int(os.getenv("DB_MAX_OVERFLOW", "20"))
