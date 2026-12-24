import logging
import sys

from app.config import paths, settings
from app.core import logs
from app.core.instance import InstanceLock
from app.database import db
from app.database.writer import Writer


def main(argv: list[str] | None = None) -> int:
    smoke = "--smoke" in (sys.argv[1:] if argv is None else argv)
    root = paths.data_dir()
    lock = InstanceLock(root / "app.lock")
    if not lock.acquire():
        return 2
    handler = logs.setup(root / "logs")
    log = logging.getLogger("selwy_guard")
    writer: Writer | None = None
    try:
        config = settings.load(root / "settings.json")
        path = root / "selwy_guard.db"
        conn, recovered = db.open_database(path, root / "backups")
        conn.close()
        writer = Writer(path)
        log.info("foundation ready (database recovered: %s)", recovered)
        from app.ui.window import run

        return run(config, root / "settings.json", writer, smoke)
    except Exception:
        log.exception("startup failed")
        return 1
    finally:
        if writer:
            writer.close()
        logging.getLogger().removeHandler(handler)
        handler.close()
        lock.release()


if __name__ == "__main__":
    raise SystemExit(main())
