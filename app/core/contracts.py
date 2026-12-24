"""SELWY GUARD module contracts (Phase 2). No Qt or pywin32 imports here."""
from __future__ import annotations

from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Protocol


class ScanKind(StrEnum):
    QUICK = "quick"
    DEEP = "deep"
    CUSTOM = "custom"
    USB_QUICK = "usb_quick"
    USB_DEEP = "usb_deep"
    INSPECTOR = "inspector"


class ScanStatus(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    CANCELLED = "cancelled"
    DEVICE_REMOVED = "device_removed"
    FAILED = "failed"
    INTERRUPTED = "interrupted"


class Verdict(StrEnum):
    INFO = "info"
    SUSPICIOUS = "suspicious"
    LIKELY_MALICIOUS = "likely_malicious"
    KNOWN_THREAT = "known_threat"
    TEST_FILE = "test_file"


class ConflictChoice(StrEnum):
    KEEP_BOTH = "keep_both"
    REPLACE = "replace"
    CANCEL = "cancel"


class SgError(Exception):
    """Base error. `code` maps to a localized message; `detail` goes to the log only."""

    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}")
        self.code, self.detail = code, detail


@dataclass(frozen=True, slots=True)
class Volume:
    mount: Path
    volume_serial: str
    label: str
    filesystem: str
    size_bytes: int
    is_usb: bool


@dataclass(frozen=True, slots=True)
class FileEntry:
    path: Path
    size: int
    attributes: int
    is_reparse_point: bool


@dataclass(frozen=True, slots=True)
class Shortcut:
    target: str
    arguments: str
    working_dir: str
    icon_location: str
    show_command: int


@dataclass(frozen=True, slots=True)
class Signal:
    code: str
    group: str
    weight: int
    evidence: str
    rule_author: str | None = None
    rule_reference: str | None = None


@dataclass(frozen=True, slots=True)
class Assessment:
    verdict: Verdict
    score: int
    confidence: str
    signals: tuple[Signal, ...]
    threat_name: str | None = None


@dataclass(frozen=True, slots=True)
class Progress:
    scan_id: int
    files_seen: int
    files_skipped: int
    current: str
    total_estimate: int | None  # None -> indeterminate progress bar


@dataclass(frozen=True, slots=True)
class ScanSummary:
    scan_id: int
    status: ScanStatus
    files_seen: int
    files_skipped: int
    detections: int


class CancelToken(Protocol):
    def cancel(self, reason: ScanStatus) -> None: ...
    @property
    def reason(self) -> ScanStatus | None: ...


class VolumeProvider(Protocol):
    def list_volumes(self) -> Sequence[Volume]: ...
    def is_present(self, volume_serial: str) -> bool: ...
    def eject(self, volume_serial: str) -> None: ...


class DeviceMonitor(Protocol):
    def start(self, on_arrive: Callable[[Volume], None],
              on_remove: Callable[[str], None]) -> None: ...
    def stop(self) -> None: ...


class FileWalker(Protocol):
    def walk(self, roots: Sequence[Path], token: CancelToken) -> Iterator[FileEntry]:
        """Never follows reparse points. Unreadable entries are reported, not raised."""
        ...


class ShortcutParser(Protocol):
    def parse(self, data: bytes) -> Shortcut:
        """Pure byte parser: never resolves or launches. Raises SgError('LNK_MALFORMED')."""
        ...


class Analyzer(Protocol):
    def signals(self, entry: FileEntry) -> Sequence[Signal]: ...


class Scorer(Protocol):
    def assess(self, signals: Sequence[Signal], sha256: str | None) -> Assessment: ...


class ScanService(Protocol):
    def start(self, kind: ScanKind, roots: Sequence[Path],
              on_progress: Callable[[Progress], None]) -> int:
        """Returns scan id. Raises SgError('SCAN_ALREADY_RUNNING') per volume."""
        ...
    def cancel(self, scan_id: int) -> None: ...
    def result(self, scan_id: int) -> ScanSummary: ...


class Quarantine(Protocol):
    def isolate(self, detection_id: int, *, confirmed: bool) -> int: ...
    def restore(self, item_id: int, destination: Path | None,
                on_conflict: ConflictChoice) -> Path: ...
    def delete(self, item_id: int, *, confirmed: bool) -> None: ...
    def reconcile(self) -> None:
        """Run at startup to settle interrupted operations."""
        ...


@dataclass(frozen=True, slots=True)
class HiddenItem:
    path: Path
    attributes: int


class Recovery(Protocol):
    def preview(self, root: Path, token: CancelToken) -> Sequence[HiddenItem]: ...
    def unhide(self, items: Sequence[HiddenItem], *, confirmed: bool) -> int: ...


@dataclass(frozen=True, slots=True)
class StartupEntry:
    location: str
    name: str
    command: str
    readable: bool


class WindowsInspector(Protocol):
    def inspect(self, token: CancelToken) -> Sequence[StartupEntry]:
        """Read-only."""
        ...


@dataclass(frozen=True, slots=True)
class UpdateInfo:
    sequence: int
    version: str
    record_count: int
    key_id: str


class Updater(Protocol):
    def verify(self, package: Path) -> UpdateInfo: ...
    def apply(self, package: Path) -> UpdateInfo: ...


class ReportExporter(Protocol):
    def export(self, scan_id: int, destination: Path, fmt: str) -> Path: ...


class SettingsStore(Protocol):
    def get(self, key: str, default: object = None) -> object: ...
    def set(self, key: str, value: object) -> None: ...


@dataclass(frozen=True, slots=True)
class DetectionRecord:
    id: int
    path: Path
    sha256: str | None
    state: str
    assessment: Assessment


class DetectionRepository(Protocol):
    def list_open(self) -> Sequence[DetectionRecord]: ...
    def get(self, detection_id: int) -> DetectionRecord: ...
    def ignore(self, detection_id: int) -> None: ...
    def allow_hash(self, sha256: str, note: str) -> None: ...
