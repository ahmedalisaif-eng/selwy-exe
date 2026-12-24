import queue
import sqlite3
import threading
from collections.abc import Callable
from concurrent.futures import Future
from pathlib import Path
from typing import Any

from app.database import db

Job = tuple[Callable[[sqlite3.Connection], Any], Future[Any]]


class Writer:
    """One thread owns the write connection; each job is one transaction."""

    def __init__(self, path: Path) -> None:
        self._jobs: queue.Queue[Job | None] = queue.Queue()
        self._lock = threading.Lock()
        self._closed = False
        ready: Future[None] = Future()
        self._thread = threading.Thread(target=self._run, args=(path, ready), name="db-writer")
        self._thread.start()
        ready.result()

    def submit[T](self, job: Callable[[sqlite3.Connection], T]) -> Future[T]:
        result: Future[T] = Future()
        with self._lock:
            if self._closed:
                raise RuntimeError("writer is closed")
            self._jobs.put((job, result))
        return result

    def close(self) -> None:
        with self._lock:
            if not self._closed:
                self._closed = True
                self._jobs.put(None)
        self._thread.join()

    def _run(self, path: Path, ready: Future[None]) -> None:
        try:
            conn = db.connect(path)
        except Exception as error:
            ready.set_exception(error)
            return
        ready.set_result(None)
        while (item := self._jobs.get()) is not None:
            job, result = item
            try:
                conn.execute("BEGIN IMMEDIATE")
                value = job(conn)
                conn.execute("COMMIT")
            except Exception as error:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                result.set_exception(error)
            else:
                result.set_result(value)
        conn.close()
