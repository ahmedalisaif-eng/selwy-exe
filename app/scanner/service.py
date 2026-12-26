"""Read-only scanning: opens files for reading, never changes, moves or runs them."""
import json
import logging
import os
import sqlite3
import threading
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

import psutil

from app.database.writer import Writer
from app.detection import engine

log = logging.getLogger(__name__)
LIMIT = 5_000_000


@dataclass
class Finding:
    path: str
    verdict: str
    score: int
    codes: list[str]
    sha: str


@dataclass
class State:
    seen: int = 0
    skipped: int = 0
    current: str = ""
    status: str = "running"
    findings: list[Finding] = field(default_factory=list)
    errors: list[tuple[str, str]] = field(default_factory=list)


def now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def attributes(entry: os.DirEntry[str]) -> int:
    return int(getattr(entry.stat(follow_symlinks=False), "st_file_attributes", 0))


def quick_roots() -> list[Path]:
    home = Path.home()
    roots = [home / "Desktop", home / "Downloads", home / "OneDrive" / "Desktop"]
    if appdata := os.environ.get("APPDATA"):
        roots.append(Path(appdata) / "Microsoft/Windows/Start Menu/Programs/Startup")
    roots += [Path(p.mountpoint) for p in psutil.disk_partitions() if "removable" in p.opts]
    return [r for r in roots if r.is_dir()]


class Scan:
    def __init__(self, writer: Writer, kind: str, roots: list[Path], depth: int = 100) -> None:
        self.writer, self.kind, self.roots, self.depth = writer, kind, roots, depth
        self.state = State()
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self._run, name="scan")

    def start(self) -> None:
        self.thread.start()

    def cancel(self) -> None:
        self.stop.set()

    def _skip(self, path: str, code: str) -> None:
        self.state.skipped += 1
        if len(self.state.errors) < 500:
            self.state.errors.append((path, code))

    def _walk(self, folder: Path, depth: int) -> None:
        try:
            with os.scandir(folder) as found:
                entries = list(found)
            hidden = {
                os.path.splitext(e.name)[0].lower() for e in entries
                if attributes(e) & 2 and not e.name.lower().endswith(".lnk")
            }
        except OSError:
            self._skip(str(folder), "UNREADABLE")
            return
        for entry in entries:
            if self.stop.is_set():
                return
            try:
                attrs = attributes(entry)
                if entry.is_symlink() or attrs & 0x400:
                    self._skip(entry.path, "LINK_OR_CLOUD_ITEM")
                elif entry.is_dir(follow_symlinks=False):
                    if depth > 1:
                        self._walk(Path(entry.path), depth - 1)
                else:
                    self._file(entry, attrs, hidden)
            except (OSError, ValueError):
                self._skip(entry.path, "NOT_ANALYZED")

    def _file(self, entry: os.DirEntry[str], attrs: int, hidden: set[str]) -> None:
        self.state.seen += 1
        self.state.current = entry.path
        path = Path(entry.path)
        ext = path.suffix.lower()
        size = entry.stat(follow_symlinks=False).st_size
        relevant = ext == ".lnk" or ext in engine.SCRIPTS or path.name.lower() == "autorun.inf"
        if not relevant and size not in (68, 69, 70):
            return
        if size > (LIMIT if ext in engine.SCRIPTS else 65_536):
            self._skip(entry.path, "TOO_LARGE")
            return
        with open(path, "rb") as handle:
            data = handle.read(LIMIT)
        digest = engine.sha256(data)
        if digest == engine.EICAR_SHA:
            self.state.findings.append(Finding(entry.path, "test_file", 0, ["EICAR"], digest))
        elif relevant:
            codes = engine.signals(path, data, hidden, attrs & 6 == 6)
            verdict, score = engine.assess(codes)
            if verdict != "info":
                found = Finding(entry.path, verdict, score, sorted(codes), digest)
                self.state.findings.append(found)

    def _run(self) -> None:
        state = self.state
        try:
            targets = json.dumps([str(r) for r in self.roots])
            scan_id = self.writer.submit(lambda c: c.execute(
                "INSERT INTO scans(kind,status,targets_json,started_at) VALUES(?,'running',?,?)",
                (self.kind, targets, now()),
            ).lastrowid).result()
            status = "failed"
            try:
                for root in self.roots:
                    self._walk(root, self.depth)
                status = "cancelled" if self.stop.is_set() else "completed"
                if not all(root.exists() for root in self.roots):
                    status = "device_removed"
            finally:
                self.writer.submit(lambda c: self._save(c, scan_id, status)).result()
            state.status = status
        except Exception:
            log.exception("scan failed")
            state.status = "failed"

    def _save(self, c: sqlite3.Connection, scan_id: int | None, status: str) -> None:
        s = self.state
        c.execute(
            "UPDATE scans SET status=?,files_seen=?,files_skipped=?,finished_at=? WHERE id=?",
            (status, s.seen, s.skipped, now(), scan_id),
        )
        c.executemany(
            "INSERT INTO scan_errors(scan_id,path,code,at) VALUES(?,?,?,?)",
            [(scan_id, p, code, now()) for p, code in s.errors],
        )
        for f in s.findings:
            confidence = {"suspicious": "medium", "test_file": "confirmed"}.get(f.verdict, "high")
            row = c.execute(
                "INSERT INTO detections(scan_id,path,sha256,verdict,score,confidence,detected_at)"
                " VALUES(?,?,?,?,?,?,?)",
                (scan_id, f.path, f.sha, f.verdict, f.score, confidence, now()),
            ).lastrowid
            for code in f.codes:
                rule = engine.RULES["signals"].get(code, {"group": "test", "weight": 0})
                c.execute(
                    "INSERT INTO detection_signals(detection_id,signal_code,evidence_group,weight,"
                    "evidence) VALUES(?,?,?,?,?)",
                    (row, code, rule["group"], rule["weight"], code),
                )
