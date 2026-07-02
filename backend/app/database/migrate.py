from __future__ import annotations

import time
from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy.exc import OperationalError

from backend.app.core.config import db_init_retries

_MIGRATIONS_DIR = Path(__file__).resolve().parent / "alembic"


def run_migrations(url: str) -> None:
    retries = db_init_retries()
    for attempt in range(retries):
        try:
            command.upgrade(_alembic_config(url), "head")
            return
        except OperationalError:
            if attempt == retries - 1:
                raise
            time.sleep(1)


def _alembic_config(url: str) -> Config:
    config = Config()
    config.set_main_option("script_location", str(_MIGRATIONS_DIR))
    config.set_main_option("sqlalchemy.url", url.replace("%", "%%"))
    return config
