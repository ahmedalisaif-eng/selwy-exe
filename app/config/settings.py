import json
import logging
import os
from dataclasses import asdict, dataclass, fields
from pathlib import Path

log = logging.getLogger(__name__)


@dataclass
class Settings:
    language: str = "en"
    theme: str = "dark"
    usb_action: str = "quick_scan"
    usb_escalate: bool = True
    start_with_windows: bool = False
    notifications: bool = True
    contact_email: str = ""


CHOICES = {"language": {"en", "ar"}, "theme": {"dark"}, "usb_action": {"quick_scan", "ask", "off"}}


def load(path: Path) -> Settings:
    """Invalid values fall back to defaults; an unreadable file is kept aside."""
    result = Settings()
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ValueError("not an object")
    except FileNotFoundError:
        return result
    except ValueError:
        os.replace(path, path.with_suffix(".corrupt"))
        log.warning("settings unreadable; defaults used")
        return result
    for f in fields(Settings):
        value = raw.get(f.name, getattr(result, f.name))
        allowed = CHOICES.get(f.name)
        if type(value) is type(getattr(result, f.name)) and (not allowed or value in allowed):
            setattr(result, f.name, value)
        else:
            log.warning("invalid setting ignored: %s", f.name)
    return result


def save(settings: Settings, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_suffix(".tmp")
    temp.write_text(json.dumps(asdict(settings), indent=2), encoding="utf-8")
    os.replace(temp, path)
