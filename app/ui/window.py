import logging
import platform
import sqlite3
from concurrent.futures import Future
from pathlib import Path

from PySide6.QtCore import QSize, Qt, QTimer
from PySide6.QtGui import QCloseEvent, QFontDatabase, QIcon, QPainter, QPixmap
from PySide6.QtSvg import QSvgRenderer
from PySide6.QtWidgets import (
    QApplication,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLayout,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QPushButton,
    QScrollArea,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from app.config import settings
from app.database.writer import Writer
from app.ui import pages
from app.ui.scan_page import ScanPage
from app.ui.text import NAV, TEXT

ASSETS = Path(__file__).parent / "assets"
STATS = ("modules", "usb_card", "threats30", "files")
ICONS = ("dashboard", "bolt", "manage_search", "usb", "gpp_maybe", "inventory_2", "database",
         "analytics", "search", "tune", "info")
CARD_ICONS = ("security", "usb", "gpp_maybe", "folder_check")
STYLE = """
QWidget { background:#111315; color:#E6E8EC; font-size:14px; font-weight:400;
  font-family:'Commissioner','IBM Plex Sans Arabic','Segoe UI'; }
#side, #side QLabel, #side QListWidget, #top, #top QLabel { background:#16181C; border:0; }
QListWidget { outline:0; }
QTableWidget, QHeaderView::section { background:#1C1F24; border:1px solid #2C313A; }
QProgressBar { max-height:6px; border:0; background:#23272E; }
QProgressBar::chunk { background:#4EDEA3; }
QListWidget::item { padding:9px 10px; margin:1px 0; border-radius:6px; color:#9CA3AF; }
QListWidget::item:selected { background:#23272E; color:#4EDEA3; }
#card, #hero { background:#1C1F24; border:1px solid #2C313A; border-radius:12px; }
#card QLabel, #hero QLabel { background:transparent; border:0; }
#hero { border-color:#24503F; }
#brand, #title, #h2 { font-family:'Red Hat Display','IBM Plex Sans Arabic'; font-weight:700; }
#brand { font-size:17px; } #title { font-size:26px; } #h2 { font-size:17px; }
#value { font-family:'Red Hat Mono'; font-size:28px; }
#muted { color:#9CA3AF; font-size:12px; }
#bar { background:#4EDEA3; border-radius:3px; }
QPushButton { background:#4EDEA3; color:#003824; border:0; border-radius:8px;
  padding:10px 18px; font-weight:600; }
QPushButton:disabled { background:#23272E; color:#9CA3AF; }
#ghost { background:#23272E; color:#E6E8EC; }
"""


def pixmap(name: str, color: str = "#4EDEA3", size: int = 22) -> QPixmap:
    svg = (ASSETS / "icons" / f"{name}.svg").read_text(encoding="utf-8")
    renderer = QSvgRenderer(svg.replace("<path", f'<path fill="{color}"').encode())
    image = QPixmap(size * 2, size * 2)
    image.fill(Qt.GlobalColor.transparent)
    painter = QPainter(image)
    renderer.render(painter)
    painter.end()
    image.setDevicePixelRatio(2)
    return image


def icon_label(name: str, size: int = 22) -> QLabel:
    label = QLabel()
    label.setPixmap(pixmap(name, size=size))
    label.setFixedSize(size, size)
    return label


def named(name: str) -> QLabel:
    label = QLabel()
    label.setObjectName(name)
    return label


def load_stats(conn: sqlite3.Connection) -> dict[str, str]:
    def one(sql: str) -> str:
        value = conn.execute(sql).fetchone()[0]
        return "" if value is None else str(value)

    return {
        "open": one("SELECT count(*) FROM detections WHERE state='open' AND verdict<>'info'"),
        "held": one("SELECT count(*) FROM quarantine_items WHERE state='quarantined'"),
        "files": one("SELECT coalesce(sum(files_seen),0) FROM scans "
                     "WHERE date(started_at,'localtime')=date('now','localtime')"),
        "threats30": one(
            "SELECT count(*) FROM detections WHERE verdict NOT IN ('info','test_file') "
            "AND detected_at >= date('now','-30 days')"),
        "week": ",".join(one(
            "SELECT coalesce(sum(files_seen),0) FROM scans "  # noqa: S608
            f"WHERE date(started_at)=date('now','-{d} days')")
            for d in range(6, -1, -1)),
        "devices": one("SELECT count(*) FROM devices"),
        "last": one("SELECT max(finished_at) FROM scans WHERE status='completed'"),
    }


class Window(QMainWindow):
    def __init__(self, config: settings.Settings, config_path: Path, writer: Writer) -> None:
        super().__init__()
        self.config, self.config_path, self.writer = config, config_path, writer
        self.data: dict[str, str] | None = None
        self.failed = False
        for font in (ASSETS / "fonts").glob("*.ttf"):
            QFontDatabase.addApplicationFont(str(font))
        self.resize(1280, 860)
        self.setWindowTitle("SELWY GUARD")
        self.labels: dict[str, QLabel] = {}
        root = QWidget()
        row = QHBoxLayout(root)
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(0)
        row.addWidget(self._sidebar())
        main = QVBoxLayout()
        main.setSpacing(0)
        row.addLayout(main)
        top = QFrame()
        top.setObjectName("top")
        top.setFixedHeight(64)
        bar = QHBoxLayout(top)
        bar.setContentsMargins(24, 0, 24, 0)
        bar.addWidget(self._text("head", "h2"))
        host = named("muted")
        host.setText(f"{platform.node()} · {platform.system()} {platform.release()}")
        bar.addWidget(host)
        bar.addStretch()
        self.language = QPushButton()
        self.language.setObjectName("ghost")
        self.language.setIcon(QIcon(pixmap("translate", "#E6E8EC")))
        self.language.clicked.connect(self.toggle_language)
        bar.addWidget(self.language)
        main.addWidget(top)
        self.pages = QStackedWidget()
        main.addWidget(self.pages)
        self.setCentralWidget(root)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setWidget(self._dashboard())
        self.pages.addWidget(scroll)
        self.notices = [QLabel(alignment=Qt.AlignmentFlag.AlignCenter) for _ in NAV[1:]]
        for notice in self.notices:
            self.pages.addWidget(notice)
        self.scans = [
            ScanPage(self.writer, deep, lambda: self.config.language, self.refresh)
            for deep in (False, True)
        ]
        for index, page in enumerate(self.scans, start=1):
            old = self.pages.widget(index)
            assert old is not None  # noqa: S101
            self.pages.removeWidget(old)
            self.pages.insertWidget(index, page)
            old.hide()
        self._add_pages()
        self.nav.currentRowChanged.connect(self.set_heading)
        self.scan.clicked.connect(lambda: self.open_scan(0))
        self.deep.clicked.connect(lambda: self.open_scan(1))
        self.nav.currentRowChanged.connect(self.pages.setCurrentIndex)
        self.nav.setCurrentRow(0)
        self.retranslate()
        self.refresh()

    def _query(self, sql: str) -> list[list[str]]:
        rows = self.writer.submit(lambda c: c.execute(sql).fetchall()).result(10)
        return [["" if v is None else self._word(str(v)) for v in row] for row in rows]

    def _word(self, value: str) -> str:
        return self.tr_(value) if value in TEXT else value

    def _add_pages(self) -> None:
        def table(index: int, *args: object) -> pages.TablePage:
            title, note, columns, load = args
            assert isinstance(title, str) and isinstance(note, str)  # noqa: S101
            assert isinstance(columns, tuple) and callable(load)  # noqa: S101
            page = pages.TablePage(self.tr_, title, note, columns, load)
            old = self.pages.widget(index)
            assert old is not None  # noqa: S101
            self.pages.removeWidget(old)
            old.hide()
            self.pages.insertWidget(index, page)
            self.tables.append(page)
            return page

        self.tables: list[pages.TablePage] = []
        self.known: set[str] = set()
        self.waiting: list[str] = []
        table(3, "usb", "usb_note", ("file", "size"), self._drives)
        table(4, "threats", "readonly", ("file", "verdict", "date"), lambda: self._query(
            "SELECT path,verdict,detected_at FROM detections ORDER BY id DESC LIMIT 200"))
        table(6, "database", "no_sigs", ("version", "date"), lambda: self._query(
            "SELECT version,applied_at FROM signature_updates ORDER BY sequence DESC"))
        history = ("SELECT started_at,kind,status,files_seen,files_skipped,"
                   "(SELECT count(*) FROM detections d WHERE d.scan_id=s.id) "
                   "FROM scans s ORDER BY id DESC LIMIT 100")
        report = table(7, "reports", "report_note",
                       ("date", "type", "status", "files_n", "skipped", "flagged"),
                       lambda: self._query(history))

        def export() -> None:
            if path := pages.ask_report_path(self):
                try:
                    pages.export_report(self._query(history), path)
                except OSError:
                    report.note.setText(self.tr_("error"))

        report.add_button("export", export)
        inspector = table(8, "inspector", "inspect_note", ("location", "name", "command"),
                          pages.startup_entries)
        inspector.add_button("rescan", inspector.refresh)
        settings_page = table(9, "settings", "settings_note", ("name", "value"), lambda: [
            [self.tr_("auto_scan"), self.tr_("on" if self.config.usb_action != "off" else "off_")],
        ])
        settings_page.add_button("toggle_usb", self.toggle_usb)
        table(10, "about", "about_text", ("name", "value"), lambda: [
            ["SELWY GUARD", "0.1"],
            [self.tr_("developer"), "Ahmed Ali Al-Selwy"],
            ["Copyright", "© 2026 Ahmed Ali Al-Selwy"],
        ])
        timer = QTimer(self)
        timer.timeout.connect(self.watch_usb)
        timer.start(2000)

    def _drives(self) -> list[list[str]]:
        found = ((m, pages.device_info(m)) for m in pages.removable())
        return [[m, f"{info[1] / 1e9:.1f} GB"] for m, info in found if info]

    def toggle_usb(self) -> None:
        self.config.usb_action = "off" if self.config.usb_action != "off" else "quick_scan"
        settings.save(self.config, self.config_path)
        self.retranslate()

    def watch_usb(self) -> None:
        """Poll removable drives; record new ones and queue one read-only quick scan each."""
        present = {m for m in pages.removable() if pages.device_info(m)}
        for mount in present - self.known:
            info = pages.device_info(mount)
            if not info:
                continue
            serial, size = info
            self.writer.submit(lambda c, a=serial, b=size: c.execute(  # type: ignore[misc]
                "INSERT INTO devices(volume_serial,size_bytes,first_seen,last_seen) "
                "VALUES(?,?,datetime('now'),datetime('now')) "
                "ON CONFLICT(volume_serial,size_bytes) DO UPDATE SET last_seen=datetime('now')",
                (a, b)))
            self.waiting.append(mount)
        if present != self.known:
            self.known = present
            self.refresh()
        self.waiting = [m for m in self.waiting if m in present]
        quick = self.scans[0]
        running = quick.scan is not None and quick.scan.thread.is_alive()
        if self.waiting and not running:
            mount = self.waiting.pop(0)
            if self.config.usb_action != "off":
                quick.begin([Path(mount)])

    def set_heading(self, row: int) -> None:
        self.labels["head"].setText(self.tr_(NAV[row] if row > 0 else "head"))

    def open_scan(self, index: int) -> None:
        self.nav.setCurrentRow(index + 1)
        self.scans[index].begin()

    def closeEvent(self, event: QCloseEvent) -> None:  # noqa: N802
        for timer in self.findChildren(QTimer):
            timer.stop()
        for page in self.scans:
            page.cancel()
            if page.scan:
                page.scan.thread.join()
        super().closeEvent(event)

    def tr_(self, key: str) -> str:
        return TEXT[key][self.config.language == "ar"]

    def _text(self, key: str, style: str = "") -> QLabel:
        label = self.labels[key] = named(style)
        return label

    def _card(self, *items: QWidget | QLayout, name: str = "card") -> QFrame:
        card = QFrame()
        card.setObjectName(name)
        layout = QVBoxLayout(card)
        layout.setContentsMargins(20, 16, 20, 16)
        layout.setSpacing(8)
        for item in items:
            if isinstance(item, QLayout):
                layout.addLayout(item)
            else:
                layout.addWidget(item)
        return card

    def _line(self, *widgets: QWidget) -> QHBoxLayout:
        line = QHBoxLayout()
        for widget in widgets:
            line.addWidget(widget)
        line.addStretch()
        return line

    def _sidebar(self) -> QWidget:
        side = QFrame()
        side.setObjectName("side")
        side.setFixedWidth(240)
        column = QVBoxLayout(side)
        column.setContentsMargins(12, 16, 12, 12)
        brand = named("brand")
        brand.setText("SELWY GUARD")
        column.addLayout(self._line(icon_label("shield", 30), brand))
        column.addWidget(self._text("sub", "muted"))
        self.nav = QListWidget()
        self.nav.setIconSize(QSize(20, 20))
        for key, icon in zip(NAV, ICONS, strict=True):
            self.nav.addItem(QListWidgetItem(QIcon(pixmap(icon, "#9CA3AF")), key))
        column.addWidget(self.nav)
        for key, style in (("monitor", ""), ("off", "muted"), ("engine", "muted")):
            column.addWidget(self._text(key, style))
        return side

    def _dashboard(self) -> QWidget:
        page = QWidget()
        grid = QGridLayout(page)
        grid.setContentsMargins(24, 24, 24, 24)
        grid.setSpacing(16)
        self.status = named("title")
        self.scan, self.deep = QPushButton(), QPushButton()
        for button, icon in ((self.scan, "bolt"), (self.deep, "manage_search")):
            button.setIcon(QIcon(pixmap(icon, "#9CA3AF")))
        hero = self._card(
            self._line(icon_label("verified_user", 44), self.status),
            self._text("tagline", "h2"), self._text("about_scan", "muted"),
            self._line(self.scan, self.deep), name="hero",
        )
        grid.addWidget(hero, 0, 0, 1, 4)
        for i, (key, icon) in enumerate(zip(STATS, CARD_ICONS, strict=True)):
            value = self.labels[key + "_v"] = named("value")
            note = self.labels[key + "_n"] = named("muted")
            head = self._line(icon_label(icon), self._text(key, "muted"))
            grid.addWidget(self._card(head, value, note), 1, i)
        devices = self._card(self._text("devices_t", "h2"), self._text("no_dev", "muted"))
        layout = devices.layout()
        assert isinstance(layout, QVBoxLayout)  # noqa: S101
        layout.addStretch()
        grid.addWidget(devices, 2, 0, 1, 2)
        chart = QHBoxLayout()
        self.bars: list[QFrame] = []
        for _ in range(7):
            column = QFrame()
            column.setObjectName("bar")
            column.setFixedHeight(3)
            self.bars.append(column)
            chart.addWidget(column, alignment=Qt.AlignmentFlag.AlignBottom)
        weekly = self._card(self._text("weekly", "h2"), self._text("weekly_sub", "muted"), chart)
        weekly.setMinimumHeight(190)
        grid.addWidget(weekly, 2, 2, 1, 2)
        events = self._card(self._text("events", "h2"), self._text("no_events", "muted"))
        grid.addWidget(events, 3, 0, 1, 4)
        grid.setRowStretch(4, 1)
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
        for key, label in self.labels.items():
            if key in TEXT:
                label.setText(self.tr_(key))
        data = self.data or {}
        self.labels["modules_v"].setText("—")
        if self.config.usb_action == "off":
            self.labels["off"].setText(self.tr_("off_"))
        self.labels["modules_n"].setText(self.labels["off"].text())
        self.labels["usb_card_v"].setText(data.get("devices", "—"))
        self.labels["threats30_v"].setText(data.get("threats30", "—"))
        self.labels["threats30_n"].setText(self.tr_("held_n").format(data.get("held", "—")))
        self.labels["files_v"].setText(data.get("files", "—"))
        week = [int(n) for n in data.get("week", "0,0,0,0,0,0,0").split(",")]
        for bar, count in zip(self.bars, week, strict=True):
            bar.setFixedHeight(3 + 80 * count // max(max(week), 1))
        if self.failed:
            self.status.setText(self.tr_("error"))
        elif self.data is None:
            self.status.setText(self.tr_("loading"))
        else:
            last = self.data["last"]
            self.status.setText(self.tr_("last").format(last) if last else self.tr_("never"))
        self.scan.setText(self.tr_("start"))
        self.deep.setText(self.tr_("deep_btn"))
        for button in (self.scan, self.deep):
            button.setToolTip(self.tr_("readonly"))
        for page in self.scans:
            page.retranslate()
        for table in self.tables:
            table.refresh()
        self.set_heading(self.nav.currentRow())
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
