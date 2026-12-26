import struct
from pathlib import Path

import pytest

from app.database import db
from app.database.writer import Writer
from app.detection import engine, lnk
from app.scanner import service


def make_lnk(target: str, args: str) -> bytes:
    head = struct.pack("<I", 0x4C) + lnk.CLSID + struct.pack("<I", 0x08 | 0x20 | 0x80)
    body = b"".join(struct.pack("<H", len(v)) + v.encode("utf-16-le") for v in (target, args))
    return head.ljust(0x4C, b"\0") + body


def test_parser_rejects_garbage() -> None:
    for data in (b"", b"x" * 100, make_lnk("a", "b")[:80]):
        with pytest.raises(ValueError):
            lnk.parse(data)


@pytest.mark.parametrize("cancel", [False, True])
def test_scan_is_read_only(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, cancel: bool) -> None:
    usb = tmp_path / "usb"
    (usb / "Photos").mkdir(parents=True)
    (usb / "run.vbs").write_text("' inert test fixture")
    (usb / "Photos.lnk").write_bytes(make_lnk("C:\\Windows\\cmd.exe", "/c start run.vbs"))
    (usb / "notes.lnk").write_bytes(make_lnk("C:\\Windows\\cmd.exe", ""))
    monkeypatch.setattr(service, "attributes", lambda e: 2 if e.name == "Photos" else 0)
    before = {p: p.read_bytes() for p in usb.rglob("*") if p.is_file()}
    conn, _ = db.open_database(tmp_path / "a.db", tmp_path / "b")
    conn.close()
    writer = Writer(tmp_path / "a.db")
    scan = service.Scan(writer, "deep", [usb])
    if cancel:
        scan.cancel()
    scan.start()
    scan.thread.join(10)
    query = "SELECT status FROM scans"
    status = writer.submit(lambda c: c.execute(query).fetchone()[0]).result()
    writer.close()
    assert status == scan.state.status == ("cancelled" if cancel else "completed")
    assert [Path(f.path).name for f in scan.state.findings] == ([] if cancel else ["Photos.lnk"])
    assert cancel or scan.state.findings[0].verdict == "likely_malicious"
    assert before == {p: p.read_bytes() for p in usb.rglob("*") if p.is_file()}
    assert engine.assess({"LNK_SCRIPT_HOST"})[0] == "info"
