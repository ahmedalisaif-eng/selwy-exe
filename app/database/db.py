import logging
import os
import sqlite3
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path

log = logging.getLogger(__name__)
MIGRATIONS = Path(__file__).parent / "migrations"


class DatabaseTooNewError(RuntimeError):
    pass


def _stamp() -> str:
    return datetime.now(UTC).strftime("%Y%m%dT%H%M%S%fZ")


def connect(path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(path, isolation_level=None)
    try:
        for pragma in ("foreign_keys=ON", "journal_mode=WAL", "busy_timeout=5000"):
            conn.execute(f"PRAGMA {pragma}")
    except sqlite3.Error:
        conn.close()
        raise
    return conn


def healthy(path: Path) -> bool:
    try:
        with closing(sqlite3.connect(path)) as conn:
            row = conn.execute("PRAGMA quick_check").fetchone()
            return bool(row and row[0] == "ok")
    except sqlite3.OperationalError:
        raise  # locked or inaccessible is not corruption
    except sqlite3.DatabaseError:
        return False


def version(conn: sqlite3.Connection) -> int:
    if not conn.execute("SELECT 1 FROM sqlite_master WHERE name='schema_version'").fetchone():
        return 0
    return int(conn.execute("SELECT coalesce(max(version),0) FROM schema_version").fetchone()[0])


def backup(conn: sqlite3.Connection, folder: Path) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    target = folder / f"db-{_stamp()}.sqlite"
    with closing(sqlite3.connect(target)) as dest:
        conn.backup(dest)
    if not healthy(target):
        raise sqlite3.DatabaseError("backup failed verification")
    for old in sorted(folder.glob("db-*.sqlite"))[:-3]:
        old.unlink()
    return target


def migrate(conn: sqlite3.Connection, backups: Path, source: Path = MIGRATIONS) -> None:
    scripts = {int(p.name.split("_")[0]): p for p in source.glob("*.sql")}
    current = version(conn)
    if current > max(scripts):
        raise DatabaseTooNewError(f"schema {current} is newer than this application")
    pending = sorted(n for n in scripts if n > current)
    if current and pending:
        backup(conn, backups)
    for n in pending:
        sql = scripts[n].read_text(encoding="utf-8")
        try:
            conn.executescript(  # noqa: S608 (shipped SQL files and an int only)
                f"BEGIN IMMEDIATE;\n{sql}\n;INSERT INTO schema_version VALUES "  # noqa: S608
                f"({n}, strftime('%Y-%m-%dT%H:%M:%SZ','now'));\nCOMMIT;"  # noqa: S608
            )
        except sqlite3.Error:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise


def recover(path: Path, backups: Path) -> None:
    """Keep the damaged file, then restore the newest healthy backup if one exists."""
    stamp = _stamp()
    for suffix in ("", "-wal", "-shm"):
        part = Path(f"{path}{suffix}")
        if part.exists():
            os.replace(part, f"{path}.corrupt-{stamp}{suffix}")
    for candidate in sorted(backups.glob("db-*.sqlite"), reverse=True):
        if healthy(candidate):
            with closing(sqlite3.connect(candidate)) as src, closing(sqlite3.connect(path)) as dst:
                src.backup(dst)
            return


def open_database(path: Path, backups: Path) -> tuple[sqlite3.Connection, bool]:
    """Return (connection, recovered). Call once at startup, before any scan."""
    path.parent.mkdir(parents=True, exist_ok=True)
    recovered = path.exists() and not healthy(path)
    if recovered:
        log.error("database damaged; recovering")
        recover(path, backups)
    conn = connect(path)
    try:
        migrate(conn, backups)
        conn.execute(
            "UPDATE scans SET status='interrupted' WHERE status IN ('queued','running')"
        )
    except Exception:
        conn.close()
        raise
    return conn, recovered
