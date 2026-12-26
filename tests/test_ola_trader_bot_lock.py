import multiprocessing
import os

import pytest

from ola_trader_bot.bot_lock import acquire_lock


def _hold_lock(path, ready, release):
    lock = acquire_lock(path)
    ready.set()
    release.wait(5)
    lock.release()


def test_first_process_acquires_and_second_is_rejected(tmp_path):
    path = str(tmp_path / "ola.lock")
    ctx = multiprocessing.get_context("spawn")
    ready = ctx.Event()
    release = ctx.Event()
    process = ctx.Process(target=_hold_lock, args=(path, ready, release))
    process.start()
    try:
        assert ready.wait(5)
        with pytest.raises(RuntimeError, match="Lock already held"):
            acquire_lock(path)
    finally:
        release.set()
        process.join(5)
        if process.is_alive():
            process.terminate()
            process.join(2)
        assert process.exitcode == 0


def test_lock_can_be_reacquired_after_release(tmp_path):
    path = str(tmp_path / "ola.lock")
    first = acquire_lock(path)
    first.release()
    second = acquire_lock(path)
    second.release()


def test_stale_pid_is_replaced_when_lock_is_free(tmp_path):
    path = tmp_path / "ola.lock"
    path.write_text("999999\n", encoding="utf-8")
    lock = acquire_lock(str(path))
    try:
        assert path.read_text(encoding="utf-8") == f"{os.getpid()}\n"
    finally:
        lock.release()


def test_release_does_not_unlink_lock_path(tmp_path):
    path = tmp_path / "ola.lock"
    lock = acquire_lock(str(path))
    lock.release()
    assert path.exists()


def test_release_is_idempotent(tmp_path):
    lock = acquire_lock(tmp_path / "ola.lock")
    lock.release()
    lock.release()
    assert lock.released is True
