"""Byte-level .lnk parser. Never resolves or launches anything."""
import struct
from dataclasses import dataclass

CLSID = bytes.fromhex("0114020000000000c000000000000046")


@dataclass(frozen=True)
class Lnk:
    target: str = ""
    arguments: str = ""
    icon: str = ""


def parse(data: bytes) -> Lnk:
    try:
        if struct.unpack_from("<I", data)[0] != 0x4C or data[4:20] != CLSID:
            raise ValueError("not a shortcut")
        flags = struct.unpack_from("<I", data, 20)[0]
        at, target = 0x4C, ""
        if flags & 1:
            at += 2 + struct.unpack_from("<H", data, at)[0]
        if flags & 2:
            size, _, info, _, base = struct.unpack_from("<5I", data, at)
            if info & 1 and base < size:
                raw = data[at + base : at + size].split(b"\0")[0]
                target = raw.decode("mbcs" if _WIN else "latin-1")
            at += size
        wide = bool(flags & 0x80)
        strings: dict[int, str] = {}
        for bit in (0x4, 0x8, 0x10, 0x20, 0x40):
            if flags & bit:
                count = struct.unpack_from("<H", data, at)[0]
                end = at + 2 + count * (2 if wide else 1)
                if end > len(data):
                    raise ValueError("truncated")
                raw = data[at + 2 : end]
                strings[bit] = raw.decode("utf-16-le" if wide else "latin-1", "replace")
                at = end
        return Lnk(target or strings.get(0x8, ""), strings.get(0x20, ""), strings.get(0x40, ""))
    except struct.error as error:
        raise ValueError("truncated") from error


_WIN = __import__("sys").platform == "win32"
