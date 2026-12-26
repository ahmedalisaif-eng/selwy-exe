from pathlib import Path
from typing import Any

import pytest

from app.config import settings
from app.database import db
from app.database.writer import Writer
from app.ui import pages
from app.ui.window import Window


def test_pages_usb_autoscan_and_report(
    qtbot: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    usb = tmp_path / "usb"
    usb.mkdir()
    (usb / "a.txt").write_text("x")
    monkeypatch.setattr(pages, "removable", lambda: [str(usb)])
    conn, _ = db.open_database(tmp_path / "a.db", tmp_path / "b")
    conn.close()
    writer = Writer(tmp_path / "a.db")
    window = Window(settings.Settings(), tmp_path / "s.json", writer)
    qtbot.addWidget(window)
    window.watch_usb()
    scan = window.scans[0].scan
    assert scan is not None
    scan.thread.join(10)
    for index in range(window.nav.count()):
        window.nav.setCurrentRow(index)
    window.toggle_language()
    assert all(table.table.columnCount() for table in window.tables)
    report = window.tables[3]
    report.refresh()
    assert report.table.rowCount() == 1
    for name in ("r.html", "r.pdf"):
        pages.export_report([["<script>"]], tmp_path / name)
        assert (tmp_path / name).stat().st_size > 100
    assert "<script>" not in (tmp_path / "r.html").read_text(encoding="utf-8")
    window.close()
    writer.close()
