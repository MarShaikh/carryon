"""The Archive lock: one writer at a time (ADR-0015, ADR-0019).

Two sessions ending close together start two detached pushes, and a session
can end while someone types `sync`. Each push reads the Index, adds to it and
seals it back, so two at once can lose an entry or set the High-water mark
backwards. Every command that writes to the Archive takes this lock first.

It is an flock on ~/.carryon/archive.lock, so the kernel releases it when the
holder exits, however it exits: a push that was killed or timed out leaves no
stale lock for anyone to clear by hand. The file itself is never removed;
its presence means nothing.

A typed command waits a few seconds and then refuses with a sentence, because
a person who typed it should hear why it did not run. A hook does not wait:
the next session end will push.
"""

from __future__ import annotations

import contextlib
import fcntl
import os
import pathlib
import stat
import time

from . import config
from .destinations.base import printable

LOCK_NAME = "archive.lock"
TYPED_WAIT = 5      # seconds a typed command waits for the lock
_POLL = 0.1

# Held by this process already: `sync` runs its push half inside itself, and
# the hook job runs `push` while it holds the lock. A second flock from the
# same process would wait on itself.
_depth = 0


class Held(Exception):
    """Another process holds the lock. Raised only when typed=False."""


def lock_path(home) -> pathlib.Path:
    return config.state_dir(pathlib.Path(home)) / LOCK_NAME


@contextlib.contextmanager
def archive_lock(home, typed: bool = True):
    """Hold the Archive lock for the block.

    typed=True waits up to TYPED_WAIT seconds, then raises SystemExit naming
    the lock. typed=False raises Held at once. A lock file carryon would not
    open is a SystemExit either way, worded like every other state file.
    """
    global _depth
    if _depth:
        _depth += 1
        try:
            yield
        finally:
            _depth -= 1
        return

    home = pathlib.Path(home)
    path, why = config.state_write_path(home, LOCK_NAME)
    if path is None:
        raise SystemExit(why)
    fd = _open(path)
    try:
        deadline = time.monotonic() + (TYPED_WAIT if typed else 0)
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    if not typed:
                        raise Held(str(path))
                    raise SystemExit(
                        "another carryon command is writing to the Archive "
                        f"and holds {printable(str(path))}; waited "
                        f"{TYPED_WAIT}s. Run this again when it has "
                        "finished - a push from a session end usually takes "
                        "less than a minute.")
                time.sleep(_POLL)
        _depth = 1
        try:
            yield
        finally:
            _depth = 0
    finally:
        os.close(fd)   # releases the flock


def _open(path: pathlib.Path) -> int:
    """The lock file's descriptor. O_NOFOLLOW for the reason every write
    under ~/.carryon has it (ADR-0007), and O_NONBLOCK because a fifo at
    the name would otherwise hold the command on open()."""
    flags = (os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK
             | getattr(os, "O_CLOEXEC", 0))
    try:
        fd = os.open(path, flags, 0o600)
    except OSError as exc:
        raise SystemExit(f"{printable(str(path))}: carryon would not open "
                         f"its Archive lock ({exc.strerror or exc})")
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise SystemExit(f"{printable(str(path))}: {config.WHY_NOT_ORDINARY}")
    return fd
