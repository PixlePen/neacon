"""PostgreSQL-Zugriff (psycopg 3) mit Verbindungspool und versionierten Migrationen."""
from __future__ import annotations

import atexit
import logging
import re
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

import psycopg
from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool

from .config import get_settings

log = logging.getLogger(__name__)
MIGRATIONS = Path(__file__).resolve().parent / "migrations"
_pool: ConnectionPool | None = None
_MIGRATION_LOCK = 7_340_001  # pg_advisory_lock-Schlüssel


def pool() -> ConnectionPool:
    global _pool
    if _pool is None:
        _pool = ConnectionPool(
            get_settings().database_url,
            min_size=1,
            max_size=10,
            kwargs={"row_factory": dict_row, "autocommit": False},
            open=True,
            name="neacon",
        )
        atexit.register(close_pool)
    return _pool


def close_pool() -> None:
    global _pool
    if _pool is not None:
        _pool.close()
        _pool = None


@contextmanager
def tx() -> Iterator[psycopg.Connection]:
    """Transaktion: Commit bei Erfolg, Rollback bei Fehler."""
    with pool().connection() as con:
        with con.transaction():
            yield con


def one(sql: str, params: tuple | dict = ()) -> dict | None:
    with tx() as con:
        return con.execute(sql, params).fetchone()


def all_(sql: str, params: tuple | dict = ()) -> list[dict]:
    with tx() as con:
        return con.execute(sql, params).fetchall()


def migrate() -> list[int]:
    """Spielt fehlende Migrationen ein (mehrfacher Start ist durch Advisory-Lock sicher)."""
    files = sorted(MIGRATIONS.glob("*.sql"))
    applied: list[int] = []
    with psycopg.connect(get_settings().database_url, autocommit=True) as con:
        con.execute("SELECT pg_advisory_lock(%s)", (_MIGRATION_LOCK,))
        try:
            con.execute("CREATE TABLE IF NOT EXISTS schema_migrations (version int PRIMARY KEY, name text NOT NULL, applied_at timestamptz NOT NULL DEFAULT now())")
            done = {r[0] for r in con.execute("SELECT version FROM schema_migrations")}
            for f in files:
                m = re.match(r"(\d+)_", f.name)
                if not m:
                    continue
                version = int(m.group(1))
                if version in done:
                    continue
                log.info("Migration %s wird eingespielt", f.name)
                with con.transaction():
                    con.execute(f.read_text(encoding="utf-8"))
                    con.execute("INSERT INTO schema_migrations (version, name) VALUES (%s, %s)", (version, f.name))
                applied.append(version)
        finally:
            con.execute("SELECT pg_advisory_unlock(%s)", (_MIGRATION_LOCK,))
    return applied


def schema_version() -> int:
    row = one("SELECT COALESCE(MAX(version), 0) AS v FROM schema_migrations")
    return int(row["v"]) if row else 0
