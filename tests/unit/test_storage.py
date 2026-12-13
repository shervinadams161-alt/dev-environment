"""Durable-state tests: SQLite persistence, schema, audit and recovery.

The database is the only thing that remembers a workspace across a restart, so its failure modes are
operational failure modes: a lost transaction means a workspace whose rows vanished, a broken schema
means the control plane will not start, and an audit gap means a security event left no trace.

Everything here runs against a real SQLite file in a temp directory — no mocks. A mocked database can
only prove that the code calls the methods the test expects, which is exactly the assumption that hides
bugs.
"""

from __future__ import annotations

import pathlib
import sqlite3
import threading

import pytest

from infrastructure.storage.sqlite import Database


@pytest.fixture()
def db(tmp_path: pathlib.Path) -> Database:
    # The constructor creates the parent directory and initialises the schema.
    return Database(tmp_path / "state" / "self.db")


# --------------------------------------------------------------------------- schema


def test_initialisation_creates_the_expected_tables(db: Database) -> None:
    names = {
        row["name"]
        for row in db.query("select name from sqlite_master where type = 'table'")
    }
    for required in ("workspaces", "executions", "audit_events", "snapshots", "artifacts", "meta"):
        assert required in names, f"table {required!r} missing; got {sorted(names)}"


def test_initialisation_is_idempotent(tmp_path: pathlib.Path) -> None:
    """The control plane re-initialises on every start; a non-idempotent schema means a crash loop."""
    path = tmp_path / "self.db"
    Database(path)
    Database(path)  # must not raise "table already exists"


def test_schema_version_is_recorded(db: Database) -> None:
    assert db.get_meta("schema_version") is not None


def test_wal_mode_is_enabled(db: Database) -> None:
    """WAL lets the metrics collector read while a write is in flight, instead of blocking."""
    mode = db.query_one("pragma journal_mode")
    assert mode is not None
    assert list(mode.values())[0].lower() == "wal"


# --------------------------------------------------------------------------- persistence


def test_data_survives_reopening_the_database(tmp_path: pathlib.Path) -> None:
    """The whole point of not using an in-memory store."""
    path = tmp_path / "self.db"
    first = Database(path)
    first.set_meta("probe", "survives")

    second = Database(path)
    assert second.get_meta("probe") == "survives"


def test_transaction_rolls_back_on_exception(db: Database) -> None:
    """A half-written workspace row is worse than none: it looks real to every later query."""
    db.set_meta("counter", "before")
    with pytest.raises(RuntimeError):
        with db.transaction() as conn:
            conn.execute("update meta set value = 'after' where key = 'counter'")
            raise RuntimeError("simulated failure mid-transaction")
    assert db.get_meta("counter") == "before"


def test_transaction_commits_on_success(db: Database) -> None:
    with db.transaction() as conn:
        conn.execute("insert or replace into meta(key, value) values ('committed', 'yes')")
    assert db.get_meta("committed") == "yes"


def test_connections_are_per_thread(db: Database) -> None:
    """SQLite objects are not shareable across threads; the pool must give each thread its own.

    The API handles requests on multiple threads, so a single shared connection would raise
    ``ProgrammingError: SQLite objects created in a thread can only be used in that same thread``.
    """
    results: list[str | None] = []
    errors: list[BaseException] = []

    def worker(value: str) -> None:
        try:
            db.set_meta(f"thread_{value}", value)
            results.append(db.get_meta(f"thread_{value}"))
        except BaseException as exc:  # noqa: BLE001 - we want to see any failure
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(str(i),)) for i in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert not errors, f"thread-local connections failed: {errors}"
    assert sorted(results) == [str(i) for i in range(8)]


# --------------------------------------------------------------------------- audit


def test_audit_events_are_recorded_and_ordered_newest_first(db: Database) -> None:
    db.record_audit(event="workspace.create", workspace="ws-a", payload={"n": 1})
    db.record_audit(event="exec.run", workspace="ws-a", payload={"n": 2})

    events = db.list_audit(limit=10)
    assert len(events) == 2
    # Asserting membership would pass in either order, which would make the "newest first" claim
    # untested. The audit view reads newest-first, so the later event must come first.
    assert events[0]["event"] == "exec.run"
    assert events[1]["event"] == "workspace.create"


def test_audit_can_be_filtered_by_workspace(db: Database) -> None:
    db.record_audit(event="workspace.create", workspace="ws-a")
    db.record_audit(event="workspace.create", workspace="ws-b")
    only_a = db.list_audit(workspace="ws-a")
    assert {e["workspace"] for e in only_a} == {"ws-a"}
    assert len(only_a) == 1


def test_audit_count_reflects_writes(db: Database) -> None:
    before = db.audit_count()
    db.record_audit(event="probe", workspace=None)
    assert db.audit_count() == before + 1


def test_audit_pruning_keeps_the_newest(db: Database) -> None:
    """Retention must drop the oldest rows; pruning the newest would hide recent attacks."""
    for i in range(20):
        db.record_audit(event=f"action-{i:02d}", workspace=None)
    db.prune_audit(keep=5)
    remaining = db.list_audit(limit=100)
    assert len(remaining) == 5
    assert remaining[0]["event"] == "action-19"


# --------------------------------------------------------------------------- health


def test_integrity_check_passes_on_a_healthy_database(db: Database) -> None:
    ok, detail = db.integrity_check()
    assert ok, detail


def test_corrupting_the_main_file_alone_is_recovered_from_the_wal(tmp_path: pathlib.Path) -> None:
    """WAL recovery, demonstrated rather than assumed.

    Writing garbage over the main database file while the ``-wal`` file survives does **not** corrupt the
    logical database: SQLite replays the WAL, which still holds the schema and the committed pages. This
    was discovered by writing this test the other way around and watching it fail — the "corruption" was
    being repaired automatically.

    It matters operationally: it means a truncated or zeroed main file is often recoverable, and an
    operator should try reopening before restoring a backup.
    """
    path = tmp_path / "self.db"
    first = Database(path)
    first.set_meta("survives_via_wal", "yes")

    path.write_bytes(b"not a sqlite database" * 100)

    second = Database(path)
    ok, detail = second.integrity_check()
    assert ok, f"expected WAL recovery, got {detail}"
    assert second.get_meta("survives_via_wal") == "yes"


def test_unrecoverable_corruption_fails_loudly_at_open(tmp_path: pathlib.Path) -> None:
    """With the WAL gone there is nothing to replay, and opening must fail *loudly*.

    The requirement is not that this case is survivable — it is that it is **not silent**. A control
    plane that treats an unreadable database as empty would create new workspace rows and orphan every
    existing workspace while reporting health checks as green.
    """
    from infrastructure.core.errors import StorageError

    path = tmp_path / "self.db"
    Database(path).set_meta("a", "1")
    for suffix in ("-wal", "-shm"):
        sidecar = path.with_suffix(path.suffix + suffix)
        if sidecar.exists():
            sidecar.unlink()
    path.write_bytes(b"not a sqlite database" * 100)

    with pytest.raises(StorageError) as caught:
        Database(path)
    assert "cannot initialise database" in str(caught.value).lower()
    assert "not a database" in str(caught.value).lower()


def test_stats_reports_counts_and_size(db: Database) -> None:
    stats = db.stats()
    assert "size_bytes" in stats
    assert stats["size_bytes"] > 0


# --------------------------------------------------------------------------- recovery


def test_reopening_after_an_abrupt_close_recovers(tmp_path: pathlib.Path) -> None:
    """Simulates the control plane being killed without a clean shutdown.

    WAL means the file is left in a recoverable state; the next open replays it. If this fails, a crash
    would require manual ``sqlite3 var/state/self.db`` surgery to start again.
    """
    path = tmp_path / "self.db"
    first = Database(path)
    first.set_meta("before_crash", "1")
    # Drop the object without closing cleanly.
    del first

    second = Database(path)
    assert second.get_meta("before_crash") == "1"
    ok, detail = second.integrity_check()
    assert ok, detail


def test_missing_parent_directories_are_created(tmp_path: pathlib.Path) -> None:
    """``initialise()`` is called before ``ensure_directories()`` in some paths; it must cope."""
    deep = tmp_path / "a" / "b" / "c" / "self.db"
    Database(deep)
    assert deep.exists()


def test_concurrent_writers_do_not_corrupt(db: Database) -> None:
    """Two workspaces finishing at once must both land. WAL + per-thread connections should hold."""
    errors: list[BaseException] = []

    def writer(tag: int) -> None:
        try:
            for i in range(10):
                db.record_audit(event=f"w{tag}-{i}", workspace=f"ws-{tag}")
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=writer, args=(i,)) for i in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert not errors, f"concurrent writes failed: {errors}"
    assert db.audit_count() == 40
    ok, detail = db.integrity_check()
    assert ok, detail
