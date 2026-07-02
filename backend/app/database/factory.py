from __future__ import annotations

from backend.app.core.config import database_url
from backend.app.database.sqlite import SQLiteStore
from backend.app.database.sqlalchemy_store import SQLAlchemyStore


def create_store():
    url = database_url()
    if url:
        return SQLAlchemyStore(url)
    return SQLiteStore()
