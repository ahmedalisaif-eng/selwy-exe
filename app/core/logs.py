import logging
import re
from logging.handlers import RotatingFileHandler
from pathlib import Path

_PROFILE = re.compile(r"(?i)\b[a-z]:[\\/]+users[\\/]+[^\\/\r\n\"']+")


def redact(text: str) -> str:
    return _PROFILE.sub("%USERPROFILE%", text)


class RedactingFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        return redact(super().format(record))


def setup(log_dir: Path) -> logging.Handler:
    log_dir.mkdir(parents=True, exist_ok=True)
    handler = RotatingFileHandler(
        log_dir / "selwy_guard.log", maxBytes=2_000_000, backupCount=5, encoding="utf-8"
    )
    handler.setFormatter(RedactingFormatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    root = logging.getLogger()
    root.addHandler(handler)
    root.setLevel(logging.INFO)
    return handler
