import html
import os
import shutil
import sys
from collections.abc import Callable, Sequence
from pathlib import Path

import psutil
from PySide6.QtGui import QPageSize, QPdfWriter, QTextDocument
from PySide6.QtWidgets import (
    QFileDialog,
    QHeaderView,
    QLabel,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

Rows = Sequence[Sequence[str]]


class TablePage(QWidget):
    """Title, note, optional buttons and a read-only table."""

    def __init__(self, tr: Callable[[str], str], title: str, note: str,
                 columns: Sequence[str], load: Callable[[], Rows]) -> None:
        super().__init__()
        self.tr_, self.keys, self.load = tr, (title, note, *columns), load
        self.box = QVBoxLayout(self)
        self.box.setContentsMargins(24, 24, 24, 24)
        self.title, self.note = QLabel(), QLabel()
        self.title.setObjectName("title")
        self.note.setWordWrap(True)
        self.table = QTableWidget(0, len(columns))
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        for widget in (self.title, self.note, self.table):
            self.box.addWidget(widget)
        self.buttons: list[tuple[QPushButton, str]] = []

    def add_button(self, key: str, action: Callable[[], None]) -> None:
        button = QPushButton()
        button.clicked.connect(lambda: action())
        self.box.insertWidget(2, button)
        self.buttons.append((button, key))

    def refresh(self) -> None:
        title, note, *columns = self.keys
        self.title.setText(self.tr_(title))
        self.note.setText(self.tr_(note))
        for button, key in self.buttons:
            button.setText(self.tr_(key))
        self.table.setHorizontalHeaderLabels([self.tr_(c) for c in columns])
        rows = self.load()
        self.table.setRowCount(len(rows))
        for r, row in enumerate(rows):
            for c, value in enumerate(row):
                item = QTableWidgetItem(value)
                item.setToolTip(value)
                self.table.setItem(r, c, item)


def removable() -> list[str]:
    return [p.mountpoint for p in psutil.disk_partitions() if "removable" in p.opts]


def device_info(mount: str) -> tuple[str, int] | None:
    try:
        return f"{os.stat(mount).st_dev:08X}", shutil.disk_usage(mount).total
    except OSError:
        return None  # empty card reader or drive just removed


def startup_entries() -> list[tuple[str, str, str]]:
    """Read-only: Run keys and Startup folders. Scheduled tasks are not inspected."""
    found: list[tuple[str, str, str]] = []
    for variable in ("APPDATA", "PROGRAMDATA"):
        base = os.environ.get(variable)
        if not base:
            continue
        folder = Path(base) / "Microsoft/Windows/Start Menu/Programs/Startup"
        try:
            found += [(str(folder), p.name, str(p)) for p in folder.iterdir()
                      if p.name.lower() != "desktop.ini"]
        except OSError:
            found.append((str(folder), "?", "UNREADABLE"))
    if sys.platform == "win32":
        import winreg

        for hive, label in ((winreg.HKEY_CURRENT_USER, "HKCU"),
                            (winreg.HKEY_LOCAL_MACHINE, "HKLM")):
            for name in ("Run", "RunOnce"):
                path = rf"Software\Microsoft\Windows\CurrentVersion\{name}"
                try:
                    with winreg.OpenKey(hive, path) as key:
                        for i in range(winreg.QueryInfoKey(key)[1]):
                            value = winreg.EnumValue(key, i)
                            found.append((f"{label}\\{name}", value[0], str(value[1])))
                except FileNotFoundError:
                    continue
                except OSError:
                    found.append((f"{label}\\{name}", "?", "UNREADABLE"))
    return found


def export_report(rows: Rows, destination: Path) -> None:
    body = "".join(
        "<tr>" + "".join(f"<td>{html.escape(v)}</td>" for v in row) + "</tr>" for row in rows
    )
    text = (
        "<html><head><meta charset='utf-8'></head><body><h1>SELWY GUARD scan history</h1>"
        "<p>Copyright © 2026 Ahmed Ali Al-Selwy</p>"
        "<table border='1' cellpadding='4'><tr><th>Date (UTC)</th><th>Type</th><th>Status</th>"
        f"<th>Files</th><th>Skipped</th><th>Flagged</th></tr>{body}</table></body></html>"
    )
    if destination.suffix.lower() == ".pdf":
        document, writer = QTextDocument(), QPdfWriter(str(destination))
        writer.setPageSize(QPageSize(QPageSize.PageSizeId.A4))
        document.setHtml(text)
        document.print_(writer)
    else:
        destination.write_text(text, encoding="utf-8")


def ask_report_path(parent: QWidget) -> Path | None:
    kinds = "HTML (*.html);;PDF (*.pdf)"
    name, _ = QFileDialog.getSaveFileName(parent, "", "selwy-report.html", kinds)
    return Path(name) if name else None
