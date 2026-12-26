import os
import subprocess
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import pytest
from PySide6.QtCore import Qt

from app.config import settings
from app.core.instance import InstanceLock
from app.database import db
from app.database.writer import Writer
from app.ui.text import NAV
from app.ui.window import Window


def make_writer(tmp_path: Path) -> Writer:
    conn, _ = db.open_database(tmp_path / "a.db", tmp_path / "b")
    conn.close()
    return Writer(tmp_path / "a.db")


def test_writer_serializes_and_rolls_back(tmp_path: Path) -> None:
    writer = make_writer(tmp_path)
    names: set[str] = set()

    def insert(i: int) -> None:
        def job(c: Any) -> None:
            names.add(threading.current_thread().name)
            c.execute("INSERT INTO settings VALUES(?, '1', 't')", (str(i),))

        writer.submit(job).result()

    with ThreadPoolExecutor(8) as pool:
        list(pool.map(insert, range(200)))

    def bad(c: Any) -> None:
        c.execute("DELETE FROM settings")
        raise ValueError

    with pytest.raises(ValueError):
        writer.submit(bad).result()
    count = writer.submit(lambda c: c.execute("SELECT count(*) FROM settings").fetchone()[0])
    assert count.result() == 200 and names == {"db-writer"}
    writer.close()
    with pytest.raises(RuntimeError):
        writer.submit(lambda c: None)


def test_single_instance_across_processes(tmp_path: Path) -> None:
    lock = InstanceLock(tmp_path / "l")
    assert lock.acquire()
    code = ("import sys; from pathlib import Path; from app.core.instance import InstanceLock;"
            "sys.exit(0 if InstanceLock(Path(sys.argv[1])).acquire() else 2)")
    command = [sys.executable, "-c", code, str(tmp_path / "l")]
    assert subprocess.run(command, check=False).returncode == 2  # noqa: S603
    lock.release()
    assert subprocess.run(command, check=False).returncode == 0  # noqa: S603


def test_window_navigation_language_and_data(qtbot: Any, tmp_path: Path) -> None:
    writer = make_writer(tmp_path)
    window = Window(settings.Settings(), tmp_path / "s.json", writer)
    qtbot.addWidget(window)
    qtbot.waitUntil(lambda: window.data is not None or window.failed)
    assert not window.failed
    assert window.labels["threats30_v"].text() == "0" and not window.scan.isEnabled()
    for i in range(len(NAV)):
        window.nav.setCurrentRow(i)
        assert window.pages.currentIndex() == i
    window.toggle_language()
    assert window.layoutDirection() == Qt.LayoutDirection.RightToLeft
    assert settings.load(tmp_path / "s.json").language == "ar"
    writer.close()


def test_app_starts_and_shuts_down(tmp_path: Path) -> None:
    env = {**os.environ, "SELWY_GUARD_DATA": str(tmp_path)}
    command = [sys.executable, "main.py", "--smoke"]
    assert subprocess.run(command, env=env, check=False, timeout=60).returncode == 0  # noqa: S603
    assert InstanceLock(tmp_path / "app.lock").acquire()
