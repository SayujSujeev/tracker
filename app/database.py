"""SQLAlchemy engine and sessions. PostgreSQL is preferred; SQLite is the fallback."""

from __future__ import annotations

from contextlib import contextmanager

from sqlalchemy import create_engine, event
from sqlalchemy.orm import DeclarativeBase, sessionmaker

from app.config import settings


class Base(DeclarativeBase):
    pass


def _build_engine():
    url = settings.resolved_database_url
    kwargs: dict = {"pool_pre_ping": True}
    if url.startswith("sqlite"):
        kwargs["connect_args"] = {"check_same_thread": False}
    engine = create_engine(url, **kwargs)

    @event.listens_for(engine, "connect")
    def _sqlite_pragmas(dbapi_connection, _connection_record) -> None:
        if engine.dialect.name != "sqlite":
            return
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.execute("PRAGMA journal_mode=WAL")
        cursor.close()

    return engine


engine = _build_engine()
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


def _add_missing_columns() -> None:
    """Add new columns on existing installations. Tables are never dropped."""
    from sqlalchemy import inspect, text

    inspector = inspect(engine)
    additions = {
        "feeds": {
            "last_seen_entry": "VARCHAR(1000) DEFAULT ''",
            "last_new_count": "INTEGER DEFAULT 0",
        },
        "impersonations": {"country": "VARCHAR(80) DEFAULT ''"},
        "articles": {
            "fetched_at": "TIMESTAMP",
            "date_missing": "BOOLEAN DEFAULT 0" if engine.dialect.name == "sqlite" else "BOOLEAN DEFAULT FALSE",
            "guid": "VARCHAR(500) DEFAULT ''",
            "url_hash": "VARCHAR(64) DEFAULT ''",
        },
        "cves": {
            "last_modified": "TIMESTAMP",
            "fetched_at": "TIMESTAMP",
            "kev_date_added": "TIMESTAMP",
            "epss": "FLOAT",
            "epss_percentile": "FLOAT",
            "cvss_version": "VARCHAR(16) DEFAULT ''",
        },
        "job_runs": {
            "items_fetched": "INTEGER DEFAULT 0",
            "items_new": "INTEGER DEFAULT 0",
            "items_updated": "INTEGER DEFAULT 0",
            "duration_seconds": "FLOAT DEFAULT 0",
            "error_text": "TEXT DEFAULT ''",
        },
        "application_cves": {
            "affected": "VARCHAR(20) DEFAULT 'unknown'",
            "range_text": "TEXT DEFAULT ''",
            "fixed_in": "VARCHAR(120) DEFAULT ''",
            "explanation": "TEXT DEFAULT ''",
            "confidence_band": "VARCHAR(16) DEFAULT 'low'",
        },
    }
    for table, columns in additions.items():
        if table not in inspector.get_table_names():
            continue
        existing = {column["name"] for column in inspector.get_columns(table)}
        for name, ddl in columns.items():
            if name in existing:
                continue
            with engine.begin() as connection:
                connection.execute(text(f"ALTER TABLE {table} ADD COLUMN {name} {ddl}"))


def init_db() -> None:
    from app import models  # noqa: F401

    from pathlib import Path

    Path(settings.data_dir).mkdir(parents=True, exist_ok=True)
    Path(settings.data_dir, "inputs").mkdir(parents=True, exist_ok=True)
    Base.metadata.create_all(bind=engine)
    _add_missing_columns()


@contextmanager
def session_scope():
    db = SessionLocal()
    try:
        yield db
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def get_db():
    db = SessionLocal()
    try:
        yield db
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()
