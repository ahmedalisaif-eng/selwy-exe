import os
from pathlib import Path


def data_dir() -> Path:
    override = os.environ.get("SELWY_GUARD_DATA")
    if override:
        return Path(override)
    local = os.environ.get("LOCALAPPDATA")
    base = Path(local) if local else Path.home() / ".local" / "share"
    return base / "SELWY GUARD"
