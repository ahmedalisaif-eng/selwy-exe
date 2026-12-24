import logging
import sqlite3
from concurrent.futures import Future
from pathlib import Path

from PySide6.QtCore import Qt, QTimer
from PySide6.QtWidgets import (
    QApplication,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QListWidget,
    QMainWindow,
    QPushButton,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from app.config import settings
from app.database.writer import Writer
from app.ui.text import NAV, TEXT

STATS = ("open", "held", "files", "devices")
STYLE = """
QWidget { background:#111315; color:#E6E8EC; font-size:14px;
  font-family:'Commissioner','IBM Plex Sans Arabic','Segoe UI'; }
QListWidget, #side { background:#16181C; border:0; }
QListWidget::item { padding:10px 14px; color:#9CA3AF; }
QListWidget::item:selected { background:#23272E; color:#4EDEA3; }
#card { background:#1C1F24; border:1px solid #2C313A; border-radius:8px; }
#card QLabel { background:transparent; }
#title { font-size:24px; font-weight:600; }
#value { font-size:28px; color:#4EDEA3; }
QPushButton { background:#4EDEA3; color:#003824; border:0; border-radius:6px; padding:9px 16px; }
QPushButton:disabled { background:#23272E; color:#9CA3AF; }
"""


def load_stats(conn: sqlite3.Connection) -> dict[str, str]:
    def one(sql: str) -> str:
        value = conn.execute(sql).fetchone()[0]
        return "" if value is None else str(value)

    return {
        "open": one("SELECT count(*) FROM detections WHERE state='open' AND verdict<>'info'"),
        "held": one("SELECT count(*) FROM quarantine_items WHERE state='quarantined'"),
        "files": one("SELECT coalesce(sum(files_seen),0) FROM scans "
                     "WHERE date(started_at,'localtime')=date('now','localtime')"),
        "devices": one("SELECT count(*) FROM devices"),
        "last": one("SELECT max(finished_at) FROM scans WHERE status='completed'"),
    }


class Window(QMainWindow):
    def __init__(self, config: settings.Settings, config_path: Path, writer: Writer) -> None:
        super().__init__()
        self.config, self.config_path, self.writer = config, config_path, writer
        self.data: dict[str, str] | None = None
        self.failed = False
        self.resize(1280, 820)
        self.setWindowTitle("SELWY GUARD")
        root = QWidget()
        row = QHBoxLayout(root)
        row.setContentsMargins(0, 0, 0, 0)
        side = QWidget()
        side.setObjectName("side")
        side.setFixedWidth(240)
        column = QVBoxLayout(side)
        column.addWidget(QLabel("SELWY GUARD"))
        self.nav = QListWidget()
        self.nav.addItems(NAV)
        column.addWidget(self.nav)
        self.language = QPushButton()
        self.language.clicked.connect(self.toggle_language)
        column.addWidget(self.language)
        row.addWidget(side)
        self.pages = QStackedWidget()
        row.addWidget(self.pages)
        self.setCentralWidget(root)
        self.labels: dict[str, QLabel] = {}
        self.pages.addWidget(self._dashboard())
        self.notices = [QLabel(alignment=Qt.AlignmentFlag.AlignCenter) for _ in NAV[1:]]
        for notice in self.notices:
            self.pages.addWidget(notice)
        self.nav.currentRowChanged.connect(self.pages.setCurrentIndex)
        self.nav.setCurrentRow(0)
        self.retranslate()
        self.refresh()

    def tr_(self, key: str) -> str:
        return TEXT[key][self.config.language == "ar"]

    def _card(self, *widgets: QWidget) -> QFrame:
        card = QFrame()
        card.setObjectName("card")
        layout = QVBoxLayout(card)
        layout.setContentsMargins(20, 16, 20, 16)
        for widget in widgets:
            layout.addWidget(widget)
        return card

    def _dashboard(self) -> QWidget:
        page = QWidget()
        grid = QGridLayout(page)
        grid.setContentsMargins(24, 24, 24, 24)
        grid.setSpacing(16)
        self.status, self.tagline = QLabel(), QLabel()
        self.status.setObjectName("title")
        self.scan = QPushButton()
        self.scan.setEnabled(False)
        grid.addWidget(self._card(self.status, self.tagline, self.scan), 0, 0, 1, 4)
        for i, key in enumerate(STATS):
            self.labels[key] = QLabel()
            value = self.labels[key + "_v"] = QLabel("—")
            value.setObjectName("value")
            grid.addWidget(self._card(self.labels[key], self.labels[key + "_v"]), 1, i)
        grid.setRowStretch(2, 1)
        return page

    def refresh(self) -> None:
        """Query on the writer thread; poll on the UI thread (no cross-thread Qt calls)."""
        future: Future[dict[str, str]] = self.writer.submit(load_stats)
        timer = QTimer(self)

        def poll() -> None:
            if not future.done():
                return
            timer.stop()
            error = future.exception()
            if error:
                logging.getLogger(__name__).error("dashboard load failed: %s", error)
            self._show(None if error else future.result())

        timer.timeout.connect(poll)
        timer.start(20)

    def _show(self, data: dict[str, str] | None) -> None:
        self.data, self.failed = data, data is None
        self.retranslate()

    def toggle_language(self) -> None:
        self.config.language = "en" if self.config.language == "ar" else "ar"
        settings.save(self.config, self.config_path)
        self.retranslate()

    def retranslate(self) -> None:
        arabic = self.config.language == "ar"
        self.setLayoutDirection(
            Qt.LayoutDirection.RightToLeft if arabic else Qt.LayoutDirection.LeftToRight
        )
        for i, key in enumerate(NAV):
            self.nav.item(i).setText(self.tr_(key))
        for key, notice in zip(NAV[1:], self.notices, strict=True):
            notice.setText(f"{self.tr_(key)}\n{self.tr_('soon')}")
        for key in STATS:
            self.labels[key].setText(self.tr_(key))
            self.labels[key + "_v"].setText(self.data[key] if self.data else "—")
        if self.failed:
            self.status.setText(self.tr_("error"))
        elif self.data is None:
            self.status.setText(self.tr_("loading"))
        else:
            last = self.data["last"]
            self.status.setText(self.tr_("last").format(last) if last else self.tr_("never"))
        self.tagline.setText(self.tr_("tagline"))
        self.scan.setText(self.tr_("start"))
        self.scan.setToolTip(self.tr_("soon"))
        self.language.setText("English" if arabic else "العربية")


def run(config: settings.Settings, config_path: Path, writer: Writer, smoke: bool) -> int:
    app = QApplication.instance() or QApplication([])
    assert isinstance(app, QApplication)  # noqa: S101
    app.setStyleSheet(STYLE)
    window = Window(config, config_path, writer)
    window.show()
    if smoke:
        QTimer.singleShot(1500, app.quit)
    code = app.exec()
    # The smoke run also fails if the database data never reached the window.
    return 3 if smoke and window.data is None else code
