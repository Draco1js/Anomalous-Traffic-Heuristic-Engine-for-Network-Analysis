from pathlib import Path

from sqlalchemy import create_engine, inspect, text

from backend.app.database.migrate import run_migrations
from backend.app.database.sqlalchemy_store import Base, SQLAlchemyStore


def test_alembic_initial_migration_creates_expected_tables_and_indexes(tmp_path: Path) -> None:
    database_path = tmp_path / "migrations.sqlite3"
    url = f"sqlite:///{database_path}"

    run_migrations(url)

    engine = create_engine(url, future=True)
    inspector = inspect(engine)

    assert {"pcaps", "analysis_jobs", "anomaly_alerts", "zeek_findings", "live_monitor_sessions", "alembic_version"}.issubset(
        set(inspector.get_table_names())
    )
    assert _index_names(inspector, "analysis_jobs") >= {
        "ix_analysis_jobs_created_at",
        "ix_analysis_jobs_pcap_id",
        "ix_analysis_jobs_status",
    }
    assert _index_names(inspector, "anomaly_alerts") >= {
        "ix_anomaly_alerts_created_at",
        "ix_anomaly_alerts_job_id",
        "ix_anomaly_alerts_severity",
    }
    assert _index_names(inspector, "zeek_findings") >= {
        "ix_zeek_findings_created_at",
        "ix_zeek_findings_job_id",
        "ix_zeek_findings_name",
        "ix_zeek_findings_severity",
    }
    assert _index_names(inspector, "live_monitor_sessions") >= {
        "ix_live_monitor_sessions_created_at",
        "ix_live_monitor_sessions_interface",
        "ix_live_monitor_sessions_status",
    }
    assert _column_names(inspector, "analysis_jobs") >= {
        "input_kind",
        "input_location",
        "display_name",
        "input_metadata_json",
        "analysis_detail_json",
    }

    with engine.connect() as connection:
        version = connection.execute(text("SELECT version_num FROM alembic_version")).scalar_one()

    assert version == "0005_live_monitor_sessions"


def test_sqlalchemy_store_uses_migrations_for_schema_bootstrap(tmp_path: Path) -> None:
    database_path = tmp_path / "store.sqlite3"
    store = SQLAlchemyStore(f"sqlite:///{database_path}")

    pcap = store.create_pcap("traffic.pcap", tmp_path / "traffic.pcap")

    assert pcap["filename"] == "traffic.pcap"
    assert store.metrics_summary()["pcaps"] == 1


def test_alembic_initial_migration_versions_legacy_metadata_schema(tmp_path: Path) -> None:
    database_path = tmp_path / "legacy.sqlite3"
    url = f"sqlite:///{database_path}"
    engine = create_engine(url, future=True)
    Base.metadata.create_all(engine)

    run_migrations(url)

    inspector = inspect(engine)
    assert "alembic_version" in inspector.get_table_names()
    assert "zeek_findings" in inspector.get_table_names()
    assert "live_monitor_sessions" in inspector.get_table_names()
    assert "ix_analysis_jobs_status" in _index_names(inspector, "analysis_jobs")
    assert _column_names(inspector, "analysis_jobs") >= {"input_kind", "input_location", "display_name", "analysis_detail_json"}

    with engine.connect() as connection:
        version = connection.execute(text("SELECT version_num FROM alembic_version")).scalar_one()

    assert version == "0005_live_monitor_sessions"


def _index_names(inspector, table_name: str) -> set[str]:
    return {index["name"] for index in inspector.get_indexes(table_name)}


def _column_names(inspector, table_name: str) -> set[str]:
    return {column["name"] for column in inspector.get_columns(table_name)}
