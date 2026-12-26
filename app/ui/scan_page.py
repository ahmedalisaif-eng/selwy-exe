from collections.abc import Callable
from pathlib import Path

from PySide6.QtCore import Qt, QTimer
from PySide6.QtWidgets import (
    QFileDialog,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QProgressBar,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from app.database.writer import Writer
from app.scanner.service import Scan, quick_roots
from app.ui.text import TEXT


class ScanPage(QWidget):
    def __init__(self, writer: Writer, deep: bool, language: Callable[[], str],
                 finished: Callable[[], None]) -> None:
        super().__init__()
        self.writer, self.deep, self.language, self.finished = writer, deep, language, finished
        self.scan: Scan | None = None
        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 24, 24, 24)
        self.title, self.status = QLabel(), QLabel()
        self.title.setObjectName("title")
        self.status.setWordWrap(True)
        self.start_button, self.cancel_button = QPushButton(), QPushButton()
        self.start_button.clicked.connect(lambda: self.begin())
        self.cancel_button.clicked.connect(self.cancel)
        self.cancel_button.setEnabled(False)
        buttons = QHBoxLayout()
        buttons.addWidget(self.start_button)
        buttons.addWidget(self.cancel_button)
        buttons.addStretch()
        self.bar = QProgressBar()
        self.bar.setTextVisible(False)
        self.bar.setRange(0, 1)
        self.table = QTableWidget(0, 3)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.table.setWordWrap(True)
        for widget in (self.title, buttons, self.bar, self.status, self.table):
            if isinstance(widget, QWidget):
                layout.addWidget(widget)
            else:
                layout.addLayout(widget)
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.poll)

    def tr_(self, key: str) -> str:
        return TEXT[key][self.language() == "ar"]

    def begin(self, roots: list[Path] | None = None) -> None:
        if self.scan and self.scan.thread.is_alive():
            return
        if roots is None and self.deep:
            folder = QFileDialog.getExistingDirectory(self, self.tr_("choose"))
            if not folder:
                return
            roots = [Path(folder)]
        kind, depth = ("deep", 100) if self.deep else ("quick", 3)
        self.scan = Scan(self.writer, kind, roots or quick_roots(), depth)
        self.scan.start()
        self.bar.setRange(0, 0)
        self.table.setRowCount(0)
        self.start_button.setEnabled(False)
        self.cancel_button.setEnabled(True)
        self.timer.start(150)

    def cancel(self) -> None:
        if self.scan:
            self.scan.cancel()

    def poll(self) -> None:
        if self.scan and self.scan.state.status != "running":
            self.timer.stop()
            self.bar.setRange(0, 1)
            self.bar.setValue(int(self.scan.state.status == "completed"))
            self.start_button.setEnabled(True)
            self.cancel_button.setEnabled(False)
            self.finished()
        self.retranslate()

    def retranslate(self) -> None:
        self.title.setText(self.tr_("deep" if self.deep else "quick"))
        self.start_button.setText(self.tr_("choose" if self.deep else "start"))
        self.cancel_button.setText(self.tr_("cancel"))
        self.table.setHorizontalHeaderLabels([self.tr_(k) for k in ("file", "verdict", "why")])
        if not self.scan:
            self.status.setText(self.tr_("readonly"))
            return
        s = self.scan.state
        counts = self.tr_("counts").format(s.seen, s.skipped, len(s.findings))
        current = f"\n{s.current}" if s.status == "running" else ""
        self.status.setText(f"{self.tr_('st_' + s.status)}\n{counts}{current}")
        if s.status == "running":
            return
        self.table.setRowCount(len(s.findings))
        for row, f in enumerate(s.findings):
            reasons = "\n".join(self.tr_(c) for c in f.codes)
            # Show bidi controls in names as text, then keep the path left-to-right.
            safe = "".join(
                f"[U+{ord(ch):04X}]" if "\u202a" <= ch <= "\u202e" or "\u2066" <= ch <= "\u2069"
                else ch for ch in f.path
            )
            values = (f"\u2066{safe}\u2069", self.tr_(f.verdict), reasons)
            for column, value in enumerate(values):
                item = QTableWidgetItem(value)
                item.setToolTip(value)
                item.setTextAlignment(Qt.AlignmentFlag.AlignVCenter)
                self.table.setItem(row, column, item)
        self.table.resizeRowsToContents()
