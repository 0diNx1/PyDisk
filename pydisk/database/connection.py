"""SQLite connection management with WAL, foreign keys and versioned migrations."""
from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from ..exceptions import DatabaseError
from ..utils.formatting import utc_now
from .migrations import MIGRATIONS


class Database:
    """Thin wrapper: one connection per Database object, explicit transactions."""

    def __init__(self, path: Path):
        self.path = Path(path)
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.conn = sqlite3.connect(str(self.path), timeout=30, isolation_level=None)
        except (sqlite3.Error, OSError) as e:
            raise DatabaseError(f"Cannot open case database {self.path}: {e}") from e
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys=ON")
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA synchronous=NORMAL")
        self.migrate()

    def migrate(self) -> int:
        """Apply pending migrations transactionally. Returns the current schema version."""
        self.conn.execute("CREATE TABLE IF NOT EXISTS schema_migrations(version INTEGER PRIMARY KEY, description TEXT, applied_utc TEXT)")
        done = {r[0] for r in self.conn.execute("SELECT version FROM schema_migrations")}
        for ver, desc, sql in MIGRATIONS:
            if ver in done:
                continue
            try:
                self.conn.execute("BEGIN IMMEDIATE")
                for stmt in _split(sql):
                    self.conn.execute(stmt)
                self.conn.execute("INSERT INTO schema_migrations VALUES(?,?,?)", (ver, desc, utc_now()))
                self.conn.execute("COMMIT")
            except sqlite3.Error as e:
                self.conn.execute("ROLLBACK")
                raise DatabaseError(f"Migration {ver} ({desc}) failed: {e}") from e
        return self.schema_version()

    def schema_version(self) -> int:
        return self.conn.execute("SELECT COALESCE(MAX(version),0) FROM schema_migrations").fetchone()[0]

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        """All-or-nothing block. Nested use joins the outer transaction."""
        if self.conn.in_transaction:
            yield self.conn
            return
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            yield self.conn
        except BaseException:
            self.conn.execute("ROLLBACK")
            raise
        else:
            self.conn.execute("COMMIT")

    def close(self) -> None:
        try:
            self.conn.close()
        except sqlite3.Error:
            pass


def _split(script: str) -> list[str]:
    return [s.strip() for s in script.split(";") if s.strip()]
