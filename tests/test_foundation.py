import logging
import sqlite3
from pathlib import Path

import pytest

import main
from app.config import settings
from app.core import logs
from app.database import db


def test_settings_roundtrip_and_validation(tmp_path: Path) -> None:
    p = tmp_path / "s.json"
    assert settings.load(p).contact_email == ""
    settings.save(settings.Settings(language="ar"), p)
    assert settings.load(p).language == "ar"
    p.write_text('{"language": "xx", "usb_escalate": "no"}')
    assert settings.load(p) == settings.Settings()
    p.write_text("{broken")
    assert settings.load(p) == settings.Settings()
    assert p.with_suffix(".corrupt").exists()


def test_log_redaction(tmp_path: Path) -> None:
    handler = logs.setup(tmp_path)
    logging.getLogger("t").info(r"read C:\Users\Some Person\file.txt")
    handler.close()
    logging.getLogger().removeHandler(handler)
    text = (tmp_path / "selwy_guard.log").read_text()
    assert "Some Person" not in text and "%USERPROFILE%" in text


def test_fresh_database_and_interrupted_scan(tmp_path: Path) -> None:
    path = tmp_path / "a.db"
    conn, recovered = db.open_database(path, tmp_path / "b")
    assert not recovered and db.version(conn) == 1
    assert conn.execute("PRAGMA foreign_keys").fetchone()[0] == 1
    conn.execute(
        "INSERT INTO scans(kind,status,targets_json,started_at) VALUES('quick','running','[]','t')"
    )
    conn.close()
    conn, _ = db.open_database(path, tmp_path / "b")
    assert conn.execute("SELECT status FROM scans").fetchone()[0] == "interrupted"
    conn.close()


def test_failed_migration_rolls_back_with_backup(tmp_path: Path) -> None:
    source = tmp_path / "m"
    source.mkdir()
    (source / "001_a.sql").write_text((db.MIGRATIONS / "001_initial.sql").read_text())
    conn = db.connect(tmp_path / "a.db")
    db.migrate(conn, tmp_path / "b", source)
    (source / "002_bad.sql").write_text("CREATE TABLE half(x); SELECT * FROM missing;")
    with pytest.raises(sqlite3.OperationalError):
        db.migrate(conn, tmp_path / "b", source)
    assert db.version(conn) == 1
    assert not conn.execute("SELECT 1 FROM sqlite_master WHERE name='half'").fetchone()
    assert len(list((tmp_path / "b").glob("*.sqlite"))) == 1
    conn.close()


def test_newer_database_is_refused(tmp_path: Path) -> None:
    conn, _ = db.open_database(tmp_path / "a.db", tmp_path / "b")
    conn.execute("INSERT INTO schema_version VALUES(99,'t')")
    with pytest.raises(db.DatabaseTooNewError):
        db.migrate(conn, tmp_path / "b")
    conn.close()


@pytest.mark.parametrize("with_backup", [True, False])
def test_corruption_recovery(tmp_path: Path, with_backup: bool) -> None:
    path, backups = tmp_path / "a.db", tmp_path / "b"
    conn, _ = db.open_database(path, backups)
    conn.execute("INSERT INTO settings VALUES('k','1','t')")
    if with_backup:
        db.backup(conn, backups)
    conn.close()
    path.write_bytes(b"not a database" * 100)
    conn, recovered = db.open_database(path, backups)
    assert recovered
    assert conn.execute("SELECT count(*) FROM settings").fetchone()[0] == int(with_backup)
    assert list(tmp_path.glob("a.db.corrupt-*"))
    conn.close()


def test_startup(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SELWY_GUARD_DATA", str(tmp_path))
    assert main.main() == 0
    assert (tmp_path / "selwy_guard.db").exists()
