"""Parameterized database repository supporting SQLite and PostgreSQL without SQL concatenation."""

from __future__ import annotations

import sqlite3
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class SqlStatement:
    """Holds static dialect-specific SQL literals with bind placeholders."""

    sqlite: str
    postgres: str


_SQL_CREATE_TABLE = SqlStatement(
    sqlite="""
        CREATE TABLE IF NOT EXISTS tasks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            description TEXT NOT NULL,
            severity TEXT NOT NULL,
            status TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
    """,
    postgres="""
        CREATE TABLE IF NOT EXISTS tasks (
            id SERIAL PRIMARY KEY,
            title TEXT NOT NULL,
            description TEXT NOT NULL,
            severity TEXT NOT NULL,
            status TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
    """,
)

_SQL_HEALTH = SqlStatement(sqlite="SELECT 1", postgres="SELECT 1")

_SQL_INSERT_TASK = SqlStatement(
    sqlite=(
        "INSERT INTO tasks (title, description, severity, status, created_at) "
        "VALUES (?, ?, ?, ?, ?)"
    ),
    postgres=(
        "INSERT INTO tasks (title, description, severity, status, created_at) "
        "VALUES (%s, %s, %s, %s, %s) RETURNING id"
    ),
)

_SQL_SELECT_TASK_BY_ID = SqlStatement(
    sqlite="SELECT id, title, description, severity, status, created_at FROM tasks WHERE id = ?",
    postgres="SELECT id, title, description, severity, status, created_at FROM tasks WHERE id = %s",
)

_SQL_LIST_TASKS = SqlStatement(
    sqlite=(
        "SELECT id, title, description, severity, status, created_at "
        "FROM tasks ORDER BY id DESC LIMIT ? OFFSET ?"
    ),
    postgres=(
        "SELECT id, title, description, severity, status, created_at "
        "FROM tasks ORDER BY id DESC LIMIT %s OFFSET %s"
    ),
)

_SQL_SEARCH_TASKS = SqlStatement(
    sqlite=(
        "SELECT id, title, description, severity, status, created_at "
        "FROM tasks WHERE title LIKE ? ESCAPE '\\' OR description LIKE ? ESCAPE '\\' "
        "ORDER BY id DESC LIMIT 100"
    ),
    postgres=(
        "SELECT id, title, description, severity, status, created_at "
        "FROM tasks WHERE title ILIKE %s ESCAPE '\\' OR description ILIKE %s ESCAPE '\\' "
        "ORDER BY id DESC LIMIT 100"
    ),
)

_SQL_UPDATE_STATUS = SqlStatement(
    sqlite="UPDATE tasks SET status = ? WHERE id = ?",
    postgres="UPDATE tasks SET status = %s WHERE id = %s",
)

_SQL_DELETE_TASK = SqlStatement(
    sqlite="DELETE FROM tasks WHERE id = ?",
    postgres="DELETE FROM tasks WHERE id = %s",
)

_SQL_COUNT_TOTAL = SqlStatement(
    sqlite="SELECT COUNT(*) AS cnt FROM tasks",
    postgres="SELECT COUNT(*) AS cnt FROM tasks",
)

_SQL_GROUP_STATUS = SqlStatement(
    sqlite="SELECT status, COUNT(*) AS cnt FROM tasks GROUP BY status",
    postgres="SELECT status, COUNT(*) AS cnt FROM tasks GROUP BY status",
)

_SQL_GROUP_SEVERITY = SqlStatement(
    sqlite="SELECT severity, COUNT(*) AS cnt FROM tasks GROUP BY severity",
    postgres="SELECT severity, COUNT(*) AS cnt FROM tasks GROUP BY severity",
)


def _escape_like_pattern(term: str) -> str:
    """Escape SQL LIKE wildcards so literal %, _, and \\ are treated strictly as characters."""
    escaped = term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


class TaskRepository:
    """Thread-safe parameterized data access layer for SQLite and PostgreSQL."""

    def __init__(self, database_url: str) -> None:
        self.database_url = database_url
        self._lock = threading.RLock()
        self._dialect = (
            "postgresql"
            if database_url.lower().startswith(("postgresql://", "postgres://"))
            else "sqlite"
        )
        self._sqlite_conn: sqlite3.Connection | None = None
        self._pg_conn: Any = None
        self._pg_cursor_factory: Any = None

    def _ensure_connection(self) -> None:
        if self._dialect == "sqlite":
            if self._sqlite_conn is None:
                db_target = self._resolve_sqlite_target(self.database_url)
                self._sqlite_conn = sqlite3.connect(db_target, check_same_thread=False)
                self._sqlite_conn.row_factory = sqlite3.Row
                self._sqlite_conn.execute("PRAGMA foreign_keys = ON")
        elif self._pg_conn is None or getattr(self._pg_conn, "closed", 0) != 0:
            import psycopg2
            import psycopg2.extras

            self._pg_conn = psycopg2.connect(self.database_url)
            self._pg_cursor_factory = psycopg2.extras.RealDictCursor

    def _reset_pg_on_error(self) -> None:
        if self._pg_conn is None:
            return
        if getattr(self._pg_conn, "closed", 0) != 0:
            self._pg_conn = None
            return
        try:
            self._pg_conn.rollback()
        except Exception:
            try:
                self._pg_conn.close()
            except Exception:
                pass
            self._pg_conn = None

    def _pg_query(self, sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
        assert self._pg_conn is not None
        try:
            with self._pg_conn.cursor(cursor_factory=self._pg_cursor_factory) as cur:
                cur.execute(sql, params)
                rows = [dict(r) for r in cur.fetchall()]
            self._pg_conn.commit()
            return rows
        except Exception:
            self._reset_pg_on_error()
            raise

    @staticmethod
    def _resolve_sqlite_target(database_url: str) -> str:
        if database_url in {":memory:", "sqlite:///:memory:"}:
            return ":memory:"
        if database_url.startswith("sqlite:///"):
            raw_path = database_url[len("sqlite:///") :]
            path = Path(raw_path)
            if path.parent and str(path.parent) != ".":
                path.parent.mkdir(parents=True, exist_ok=True)
            return str(path)
        raise ValueError("Unsupported SQLite DATABASE_URL format.")

    @property
    def dialect(self) -> str:
        return self._dialect

    def close(self) -> None:
        with self._lock:
            if self._sqlite_conn is not None:
                self._sqlite_conn.close()
                self._sqlite_conn = None
            if self._pg_conn is not None:
                self._pg_conn.close()
                self._pg_conn = None

    def _fetchall(self, stmt: SqlStatement, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
        with self._lock:
            self._ensure_connection()
            if self._sqlite_conn is not None:
                rows = self._sqlite_conn.execute(stmt.sqlite, params).fetchall()
                return [dict(r) for r in rows]
            return self._pg_query(stmt.postgres, params)

    def _fetchone(self, stmt: SqlStatement, params: tuple[Any, ...] = ()) -> dict[str, Any] | None:
        rows = self._fetchall(stmt, params)
        return rows[0] if rows else None

    def init_schema(self) -> None:
        with self._lock:
            self._ensure_connection()
            if self._sqlite_conn is not None:
                self._sqlite_conn.execute(_SQL_CREATE_TABLE.sqlite)
                self._sqlite_conn.commit()
            else:
                assert self._pg_conn is not None
                try:
                    with self._pg_conn.cursor() as cur:
                        cur.execute(_SQL_CREATE_TABLE.postgres)
                    self._pg_conn.commit()
                except Exception:
                    self._reset_pg_on_error()
                    raise

    def health_check(self) -> bool:
        try:
            row = self._fetchone(_SQL_HEALTH)
            return row is not None
        except Exception:
            return False

    def create_task(self, title: str, description: str, severity: str, status: str) -> dict[str, Any]:
        created_at = datetime.now(timezone.utc).isoformat()
        params = (title, description, severity, status, created_at)
        with self._lock:
            self._ensure_connection()
            if self._sqlite_conn is not None:
                cur = self._sqlite_conn.execute(_SQL_INSERT_TASK.sqlite, params)
                self._sqlite_conn.commit()
                new_id = int(cur.lastrowid)
            else:
                assert self._pg_conn is not None
                try:
                    with self._pg_conn.cursor() as cur:
                        cur.execute(_SQL_INSERT_TASK.postgres, params)
                        row = cur.fetchone()
                        new_id = int(row["id"] if isinstance(row, dict) else row[0])
                    self._pg_conn.commit()
                except Exception:
                    self._reset_pg_on_error()
                    raise
        created = self.get_task(new_id)
        if created is None:
            raise RuntimeError("Failed to retrieve newly created task.")
        return created

    def get_task(self, task_id: int) -> dict[str, Any] | None:
        return self._fetchone(_SQL_SELECT_TASK_BY_ID, (task_id,))

    def list_tasks(self, limit: int = 50, offset: int = 0) -> list[dict[str, Any]]:
        return self._fetchall(_SQL_LIST_TASKS, (limit, offset))

    def list_all_tasks(self, batch_size: int = 500) -> list[dict[str, Any]]:
        """Fetch all tasks in consistent ordered batches without silent truncation."""
        all_rows: list[dict[str, Any]] = []
        offset = 0
        with self._lock:
            while True:
                batch = self.list_tasks(limit=batch_size, offset=offset)
                if not batch:
                    break
                all_rows.extend(batch)
                if len(batch) < batch_size:
                    break
                offset += batch_size
        return all_rows

    def search_tasks(self, query: str) -> list[dict[str, Any]]:
        like_arg = _escape_like_pattern(query)
        return self._fetchall(_SQL_SEARCH_TASKS, (like_arg, like_arg))

    def update_task_status(self, task_id: int, status: str) -> dict[str, Any] | None:
        with self._lock:
            self._ensure_connection()
            if self._sqlite_conn is not None:
                cur = self._sqlite_conn.execute(_SQL_UPDATE_STATUS.sqlite, (status, task_id))
                self._sqlite_conn.commit()
                affected = cur.rowcount
            else:
                assert self._pg_conn is not None
                try:
                    with self._pg_conn.cursor() as cur:
                        cur.execute(_SQL_UPDATE_STATUS.postgres, (status, task_id))
                        affected = cur.rowcount
                    self._pg_conn.commit()
                except Exception:
                    self._reset_pg_on_error()
                    raise
        if affected == 0:
            return None
        return self.get_task(task_id)

    def delete_task(self, task_id: int) -> bool:
        with self._lock:
            self._ensure_connection()
            if self._sqlite_conn is not None:
                cur = self._sqlite_conn.execute(_SQL_DELETE_TASK.sqlite, (task_id,))
                self._sqlite_conn.commit()
                return cur.rowcount > 0
            assert self._pg_conn is not None
            try:
                with self._pg_conn.cursor() as cur:
                    cur.execute(_SQL_DELETE_TASK.postgres, (task_id,))
                    affected = cur.rowcount
                self._pg_conn.commit()
                return affected > 0
            except Exception:
                self._reset_pg_on_error()
                raise

    def audit_summary(self) -> dict[str, Any]:
        with self._lock:
            self._ensure_connection()
            if self._sqlite_conn is not None:
                total_row = self._fetchone(_SQL_COUNT_TOTAL)
                status_rows = self._fetchall(_SQL_GROUP_STATUS)
                severity_rows = self._fetchall(_SQL_GROUP_SEVERITY)
            else:
                assert self._pg_conn is not None
                try:
                    with self._pg_conn.cursor(cursor_factory=self._pg_cursor_factory) as cur:
                        cur.execute(_SQL_COUNT_TOTAL.postgres)
                        total_raw = cur.fetchone()
                        total_row = dict(total_raw) if total_raw else None
                        cur.execute(_SQL_GROUP_STATUS.postgres)
                        status_rows = [dict(r) for r in cur.fetchall()]
                        cur.execute(_SQL_GROUP_SEVERITY.postgres)
                        severity_rows = [dict(r) for r in cur.fetchall()]
                    self._pg_conn.commit()
                except Exception:
                    self._reset_pg_on_error()
                    raise
        return {
            "total_tasks": int(total_row["cnt"]) if total_row else 0,
            "by_status": {row["status"]: int(row["cnt"]) for row in status_rows},
            "by_severity": {row["severity"]: int(row["cnt"]) for row in severity_rows},
        }
