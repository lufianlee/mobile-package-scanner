from __future__ import annotations

import logging

from sqlalchemy import text
from sqlmodel import Session, SQLModel, create_engine

from app.config import settings

log = logging.getLogger(__name__)

_connect_args = (
    {"check_same_thread": False} if settings.db_url.startswith("sqlite") else {}
)
engine = create_engine(settings.db_url, connect_args=_connect_args)


# Columns added after the initial schema. SQLModel.create_all() only creates
# missing tables, not missing columns, so an upgraded binary running against a
# pre-existing SQLite file would raise OperationalError at the first Scan
# insert. For SQLite we do a minimal in-place ALTER; other dialects should
# manage migrations with a proper tool.
# SQLModel stores enum columns as the enum member NAME (upper-cased), not
# the value — match that convention so ORM reads don't raise LookupError.
_SQLITE_ADD_COLUMNS: list[tuple[str, str, str]] = [
    ("scan", "llm_mode", "VARCHAR NOT NULL DEFAULT 'PARTIAL'"),
    ("scan", "attack_surface", "JSON"),
]


def _apply_sqlite_migrations() -> None:
    if not settings.db_url.startswith("sqlite"):
        return
    with engine.begin() as conn:
        for table, col, decl in _SQLITE_ADD_COLUMNS:
            existing = {
                row[1] for row in conn.execute(text(f'PRAGMA table_info("{table}")'))
            }
            if col in existing:
                continue
            log.info("sqlite migration: ALTER TABLE %s ADD COLUMN %s", table, col)
            conn.execute(text(f'ALTER TABLE "{table}" ADD COLUMN "{col}" {decl}'))


def init_db() -> None:
    # Import models so SQLModel.metadata is populated before create_all.
    from app import models  # noqa: F401

    SQLModel.metadata.create_all(engine)
    _apply_sqlite_migrations()


def get_session() -> Session:
    return Session(engine)
