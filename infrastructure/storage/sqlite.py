"""Control-plane state: workspaces, executions, audit events, network decisions.

One SQLite database (WAL mode) is the single source of truth for the control plane.  The filesystem under
``var/workspaces`` is *derived* state: it can be rebuilt for a workspace whose ``project/`` tree survives.

Why SQLite: verified present (module 3.40.1), no server to run, transactional, one file to back up, and
adequate for the concurrency this host supports.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from ..core.errors import StorageError
from ..core.logging import get_logger
from ..core.redact import default_redactor

log = get_logger("storage.sqlite")

SCHEMA_VERSION = 1

_SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS workspaces (
    id              TEXT PRIMARY KEY,
    name            TEXT NOT NULL,
    profile         TEXT NOT NULL,
    state           TEXT NOT NULL,
    created_at      TEXT NOT NULL,
    updated_at      TEXT NOT NULL,
    memory_mb       INTEGER NOT NULL,
    pids_max        INTEGER NOT NULL,
    cpu_quota       REAL    NOT NULL,
    net_index       INTEGER,
    netns           TEXT,
    allow_git_credentials INTEGER NOT NULL DEFAULT 0,
    description     TEXT,
    labels          TEXT NOT NULL DEFAULT '{}',
    metadata        TEXT NOT NULL DEFAULT '{}',
    last_error      TEXT
);
CREATE INDEX IF NOT EXISTS idx_workspaces_state ON workspaces(state);

CREATE TABLE IF NOT EXISTS executions (
    id            TEXT PRIMARY KEY,
    workspace_id  TEXT NOT NULL,
    argv          TEXT NOT NULL,
    started_at    TEXT NOT NULL,
    duration_ms   REAL NOT NULL,
    exit_code     INTEGER,
    signal        INTEGER,
    timed_out     INTEGER NOT NULL DEFAULT 0,
    oom_killed    INTEGER NOT NULL DEFAULT 0,
    stdout_bytes  INTEGER NOT NULL DEFAULT 0,
    stderr_bytes  INTEGER NOT NULL DEFAULT 0,
    backend       TEXT NOT NULL,
    log_path      TEXT,
    error         TEXT,
    FOREIGN KEY(workspace_id) REFERENCES workspaces(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_exec_ws ON executions(workspace_id, started_at DESC);

CREATE TABLE IF NOT EXISTS audit_events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          TEXT NOT NULL,
    event       TEXT NOT NULL,
    level       TEXT NOT NULL,
    workspace   TEXT,
    actor       TEXT,
    payload     TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_ws ON audit_events(workspace, ts DESC);
CREATE INDEX IF NOT EXISTS idx_audit_event ON audit_events(event, ts DESC);

CREATE TABLE IF NOT EXISTS artifacts (
    sha256        TEXT PRIMARY KEY,
    size          INTEGER NOT NULL,
    content_type  TEXT,
    created_at    TEXT NOT NULL,
    workspace_id  TEXT,
    kind          TEXT,
    path          TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS snapshots (
    id            TEXT PRIMARY KEY,
    workspace_id  TEXT NOT NULL,
    created_at    TEXT NOT NULL,
    size          INTEGER NOT NULL,
    path          TEXT NOT NULL,
    note          TEXT
);
"""


class Database:
    """Thread-safe SQLite wrapper with a JSON-friendly row factory."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._local = threading.local()
        self._initialise()

    # -- connection management ---------------------------------------------
    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, timeout=15, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA busy_timeout=15000")
        return conn

    @property
    def conn(self) -> sqlite3.Connection:
        conn = getattr(self._local, "conn", None)
        if conn is None:
            conn = self._connect()
            self._local.conn = conn
        return conn

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            conn = self.conn
            try:
                conn.execute("BEGIN IMMEDIATE")
                yield conn
                conn.execute("COMMIT")
            except Exception:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise

    def _initialise(self) -> None:
        try:
            with self._lock:
                conn = self.conn
                conn.executescript(_SCHEMA)
                conn.execute(
                    "INSERT OR REPLACE INTO meta(key, value) VALUES('schema_version', ?)",
                    (str(SCHEMA_VERSION),),
                )
        except sqlite3.Error as exc:
            raise StorageError(f"cannot initialise database at {self.path}: {exc}") from exc

    # -- generic helpers ----------------------------------------------------
    def query(self, sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
        try:
            with self._lock:
                cursor = self.conn.execute(sql, params)
                return [dict(row) for row in cursor.fetchall()]
        except sqlite3.Error as exc:
            raise StorageError(f"query failed: {exc}", sql=sql.split("\n")[0][:120]) from exc

    def query_one(self, sql: str, params: tuple[Any, ...] = ()) -> dict[str, Any] | None:
        rows = self.query(sql, params)
        return rows[0] if rows else None

    def execute(self, sql: str, params: tuple[Any, ...] = ()) -> int:
        try:
            with self._lock:
                cursor = self.conn.execute(sql, params)
                return cursor.rowcount
        except sqlite3.Error as exc:
            raise StorageError(f"statement failed: {exc}", sql=sql.split("\n")[0][:120]) from exc

    # -- health -------------------------------------------------------------
    def integrity_check(self) -> tuple[bool, str]:
        try:
            with self._lock:
                row = self.conn.execute("PRAGMA integrity_check").fetchone()
            ok = bool(row and row[0] == "ok")
            return ok, str(row[0]) if row else "no result"
        except sqlite3.Error as exc:  # pragma: no cover
            return False, str(exc)

    def size_bytes(self) -> int:
        try:
            return self.path.stat().st_size + (
                self.path.with_suffix(self.path.suffix + "-wal").stat().st_size
                if self.path.with_suffix(self.path.suffix + "-wal").exists() else 0
            )
        except OSError:  # pragma: no cover
            return 0

    # -- audit --------------------------------------------------------------
    def record_audit(
        self, event: str, *, payload: dict[str, Any] | None = None, workspace: str | None = None,
        level: str = "INFO", actor: str | None = None,
    ) -> int:
        """Persist one audit event.  Payloads are redacted before they are stored."""
        safe = default_redactor().data(payload or {})
        ts = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) + ".%03dZ" % (
            int((time.time() % 1) * 1000)
        )
        try:
            with self._lock:
                cursor = self.conn.execute(
                    "INSERT INTO audit_events(ts, event, level, workspace, actor, payload) "
                    "VALUES (?,?,?,?,?,?)",
                    (ts, event, level, workspace, actor, json.dumps(safe, default=str)),
                )
                return int(cursor.lastrowid or 0)
        except sqlite3.Error as exc:  # pragma: no cover - audit must not break the caller
            log.error(
                "audit insert failed",
                extra={"event": "audit.insert_failed", "error": str(exc), "audit_event": event},
            )
            return 0

    def list_audit(
        self, *, workspace: str | None = None, event: str | None = None, limit: int = 100,
        since: str | None = None,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if workspace:
            clauses.append("workspace = ?")
            params.append(workspace)
        if event:
            clauses.append("event LIKE ?")
            params.append(f"{event}%")
        if since:
            clauses.append("ts >= ?")
            params.append(since)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        rows = self.query(
            f"SELECT * FROM audit_events {where} ORDER BY id DESC LIMIT ?",
            tuple(params) + (max(1, min(limit, 1000)),),
        )
        for row in rows:
            try:
                row["payload"] = json.loads(row["payload"])
            except (json.JSONDecodeError, TypeError):
                pass
        return rows

    def audit_count(self, *, workspace: str | None = None) -> int:
        if workspace:
            row = self.query_one(
                "SELECT COUNT(*) AS n FROM audit_events WHERE workspace = ?", (workspace,)
            )
        else:
            row = self.query_one("SELECT COUNT(*) AS n FROM audit_events")
        return int(row["n"]) if row else 0

    def prune_audit(self, *, keep: int = 50_000) -> int:
        """Keep the table bounded; oldest rows go first."""
        row = self.query_one("SELECT COUNT(*) AS n FROM audit_events")
        total = int(row["n"]) if row else 0
        if total <= keep:
            return 0
        return self.execute(
            "DELETE FROM audit_events WHERE id IN "
            "(SELECT id FROM audit_events ORDER BY id ASC LIMIT ?)",
            (total - keep,),
        )

    # -- meta ---------------------------------------------------------------
    def set_meta(self, key: str, value: str) -> None:
        self.execute(
            "INSERT INTO meta(key, value) VALUES(?,?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (key, value),
        )

    def get_meta(self, key: str) -> str | None:
        row = self.query_one("SELECT value FROM meta WHERE key = ?", (key,))
        return row["value"] if row else None

    def stats(self) -> dict[str, Any]:
        counts = {}
        for table in ("workspaces", "executions", "audit_events", "artifacts", "snapshots"):
            row = self.query_one(f"SELECT COUNT(*) AS n FROM {table}")
            counts[table] = int(row["n"]) if row else 0
        counts["size_bytes"] = self.size_bytes()
        counts["schema_version"] = self.get_meta("schema_version")
        return counts


__all__ = ["Database", "SCHEMA_VERSION"]
