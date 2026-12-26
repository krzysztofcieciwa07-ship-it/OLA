"""Single-instance process lock for the OLA Trader Bot.

Uses an OS advisory lock (``fcntl.flock``) and fails closed. The lock file is
intentionally retained after release: unlinking it can permit different
processes to lock different inodes under the same pathname.

Supported platforms: POSIX systems (Linux and macOS).
"""

from __future__ import annotations

import atexit
import fcntl
import logging
import os
from pathlib import Path
from typing import IO

logger = logging.getLogger("ola_bot.lock")
LOCK_PATH = os.environ.get("OLA_BOT_LOCK_PATH", "/var/run/ola_bot.lock")


class ProcessLock:
    """An acquired process lock backed by an open file descriptor."""

    def __init__(self, path: Path, fd: IO[str]) -> None:
        self.path = path
        self._fd = fd
        self._released = False

    @property
    def released(self) -> bool:
        return self._released

    def release(self) -> None:
        """Release the advisory lock; safe to call more than once."""
        if self._released:
            return
        try:
            fcntl.flock(self._fd.fileno(), fcntl.LOCK_UN)
        finally:
            self._fd.close()
            self._released = True
        logger.info("Lock released: %s (pid=%d)", self.path, os.getpid())

    def __enter__(self) -> "ProcessLock":
        if self._released:
            raise RuntimeError("Cannot re-enter a released process lock")
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.release()


def acquire_lock(lock_path: str | os.PathLike[str] = LOCK_PATH) -> ProcessLock:
    """Acquire an exclusive, non-blocking process lock.

    Raises:
        RuntimeError: if another process already owns the lock.
        OSError: if the lock file cannot be created, opened, or synced.
    """
    path = Path(lock_path).expanduser()
    path.parent.mkdir(parents=True, exist_ok=True)

    fd = path.open("a+", encoding="utf-8")
    try:
        fcntl.flock(fd.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        fd.seek(0)
        fd.truncate()
        fd.write(f"{os.getpid()}\n")
        fd.flush()
        os.fsync(fd.fileno())
    except BlockingIOError as exc:
        fd.close()
        raise RuntimeError(
            f"Lock already held: {path}. Another instance is running."
        ) from exc
    except BaseException:
        fd.close()
        raise

    lock = ProcessLock(path, fd)
    atexit.register(lock.release)
    logger.info("Lock acquired: %s (pid=%d)", path, os.getpid())
    return lock
