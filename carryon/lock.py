"""The Archive lock: one writer at a time (ADR-0015, ADR-0019).

An flock on ~/.carryon/archive.lock, so the kernel releases it however the holder exits. A typed
command waits TYPED_WAIT seconds and then refuses with a sentence; a hook does not wait and gets
HeldError, because the next session end pushes again. Re-entrant within a process: `sync` runs
push inside itself, and the hook job runs push while it holds the lock.
"""

import contextlib
import fcntl
import os
import stat
import time
from collections.abc import Generator
from pathlib import Path

from . import fs
from .text import printable

LOCK_NAME = "archive.lock"
TYPED_WAIT = 5  # seconds
_POLL = 0.1


class HeldError(Exception):
    """Another process holds the lock. Raised only when typed=False."""


class _Depth:
    count = 0


def lock_path(home: str | Path) -> Path:
    return fs.state_dir(home) / LOCK_NAME


@contextlib.contextmanager
def archive_lock(home: str | Path, *, typed: bool = True) -> Generator[None]:
    """Hold the Archive lock for the block: typed waits then exits; untyped raises at once."""
    if _Depth.count:
        _Depth.count += 1
        try:
            yield
        finally:
            _Depth.count -= 1
        return
    path = fs.state_write_path(home, LOCK_NAME)
    if isinstance(path, fs.Refused):
        raise SystemExit(path.why)
    fd = _open(path)
    try:
        _acquire(fd, path, typed=typed)
        _Depth.count = 1
        try:
            yield
        finally:
            _Depth.count = 0
    finally:
        os.close(fd)  # releases the flock


def _acquire(fd: int, path: Path, *, typed: bool) -> None:
    deadline = time.monotonic() + (TYPED_WAIT if typed else 0)
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            if time.monotonic() < deadline:
                time.sleep(_POLL)
                continue
            if not typed:
                raise HeldError(str(path)) from None
            raise SystemExit(
                f"another carryon command is writing to the Archive and holds "
                f"{printable(str(path))}; waited {TYPED_WAIT}s. Run this again when it has "
                "finished - a push from a session end usually takes less than a minute."
            ) from None
        return


def _open(path: Path) -> int:
    """O_NOFOLLOW as for every write under ~/.carryon; O_NONBLOCK so a fifo cannot hang open()."""
    flags = os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    try:
        fd = os.open(path, flags, 0o600)
    except OSError as exc:
        raise SystemExit(f"{printable(str(path))}: carryon would not open its Archive lock "
                         f"({fs.why_failed(exc)})") from exc
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise SystemExit(f"{printable(str(path))}: {fs.WHY_NOT_ORDINARY}")
    return fd
