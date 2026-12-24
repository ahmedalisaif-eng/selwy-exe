"""Phase 3 bootstrap: no user interface yet."""
import logging

from app.config import paths, settings
from app.core import logs
from app.database import db


def main() -> int:
    root = paths.data_dir()
    logs.setup(root / "logs")
    log = logging.getLogger("selwy_guard")
    try:
        settings.load(root / "settings.json")
        conn, recovered = db.open_database(root / "selwy_guard.db", root / "backups")
        conn.close()
    except Exception:
        log.exception("startup failed")
        return 1
    log.info("foundation ready (database recovered: %s)", recovered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
