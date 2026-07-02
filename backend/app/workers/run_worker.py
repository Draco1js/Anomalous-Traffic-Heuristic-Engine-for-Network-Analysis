from __future__ import annotations

from redis import Redis
from rq import Worker

from backend.app.core.config import redis_url


def main() -> None:
    redis = Redis.from_url(redis_url())
    Worker(["analysis"], connection=redis).work()


if __name__ == "__main__":
    main()
