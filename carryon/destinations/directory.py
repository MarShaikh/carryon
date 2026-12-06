"""A directory Destination, also the clone a git Destination works in.

Every path is walked one component at a time with openat and O_NOFOLLOW, from a descriptor
on the root: a symlink planted anywhere under it, or a directory swapped mid-walk, cannot
point a read or a write anywhere else (ADR-0009). A write lands under a temp name and is
renamed into place, so a reader never sees half an object.
"""

import builtins
import contextlib
import errno
import os
import stat
from collections.abc import Iterator
from pathlib import Path
from typing import Literal

from .base import Key, parse_key, report_skipped, usable_keys

TMP_PREFIX = ".carryon-tmp-"
SYMLINK = "a symlink, and a Destination does not get to point carryon at a file"
HARD_LINK = ("a hard link to a file elsewhere on this machine, and a Destination does not get "
             "to point carryon at one")
NOT_ORDINARY = "not an ordinary file"
_ABSENT = frozenset({errno.ENOENT, errno.ENOTDIR})
_DIRECTORY = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
_NOBODY_ELSE = ("Nothing carryon wrote put that there; remove it, or use a Destination nobody "
                "else writes to.")


def why_failed(exc: OSError, what: str) -> str:
    if exc.errno == errno.ELOOP:
        return f"{what} is {SYMLINK}"
    if exc.errno == errno.ENAMETOOLONG:
        return f"{what} is a name too long for this filesystem"
    if exc.errno in (errno.EACCES, errno.EPERM):
        return f"{what} cannot be reached from here - no permission"
    return f"{what}: {exc.strerror or exc}"


def _not_an_object(info: os.stat_result) -> str | None:
    if not stat.S_ISREG(info.st_mode):
        return NOT_ORDINARY
    return HARD_LINK if info.st_nlink > 1 else None


def _unlink_object(at: int, leaf: str) -> str | None:
    """Unlink `leaf` if it is an object; why it is still there otherwise. A non-object is none."""
    try:
        if stat.S_ISREG(os.stat(leaf, dir_fd=at, follow_symlinks=False).st_mode):
            os.unlink(leaf, dir_fd=at)
    except OSError as exc:
        if exc.errno not in _ABSENT:
            return f"this machine would not delete it ({why_failed(exc, 'the object')})"
    return None


def _child(at: int, name: str, *, create: bool) -> int:
    """The directory `name` under `at`, never through a link; ELOOP when it is one."""
    if create:
        with contextlib.suppress(FileExistsError):  # there already, or another writer made it
            os.mkdir(name, 0o755, dir_fd=at)
    try:
        return os.open(name, _DIRECTORY, dir_fd=at)
    except OSError as exc:
        if exc.errno not in (errno.ENOTDIR, errno.ELOOP):
            raise
        try:
            linked = stat.S_ISLNK(os.stat(name, dir_fd=at, follow_symlinks=False).st_mode)
        except OSError:
            raise exc from None  # gone since the open: answer what the open said
        if linked:
            raise OSError(errno.ELOOP, os.strerror(errno.ELOOP), name) from exc
        raise


class DirectoryDestination:
    def __init__(self, root: Path | str, *, hidden: frozenset[str] = frozenset(),
                 label: str = "") -> None:
        super().__init__()
        self.root = Path(root).expanduser()
        self.hidden = hidden  # names under the root that are not objects
        self.label = label or f"directory {self.root}"  # what reports call it

    def describe(self) -> str:
        return self.label

    def _skip(self, key: str, why: str) -> None:
        report_skipped(self.describe(), key, why)

    def _descend(self, key: str, *, create: bool) -> tuple[int, str] | str | None:
        """(descriptor of the key's directory, leaf name); None when absent; why when refused."""
        parts = parse_key(key).split("/")
        what = "the Destination's root"
        try:
            if create:
                self.root.mkdir(parents=True, exist_ok=True)
            at = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
            for part in parts[:-1]:
                what = f"the component {part!r}"
                try:
                    child = _child(at, part, create=create)
                finally:
                    os.close(at)
                at = child
        except OSError as exc:
            return None if exc.errno in _ABSENT and not create else why_failed(exc, what)
        return at, parts[-1]

    def read(self, key: str) -> bytes | None:
        walked = self._descend(key, create=False)
        if not isinstance(walked, tuple):
            if walked is not None:
                self._skip(key, walked)
            return None
        at, leaf = walked
        try:
            fd = os.open(leaf, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=at)
        except OSError as exc:
            if exc.errno not in _ABSENT:
                self._skip(key, why_failed(exc, "the object"))
            return None
        finally:
            os.close(at)
        try:
            why = _not_an_object(os.fstat(fd))  # before fdopen, which raises on a directory
            if why is None:
                with os.fdopen(fd, "rb", closefd=False) as handle:
                    return handle.read()
        except OSError as exc:
            why = why_failed(exc, "the object")
        finally:
            os.close(fd)
        self._skip(key, why)
        return None

    def write(self, key: str, data: bytes) -> None:
        walked = self._descend(key, create=True)
        if not isinstance(walked, tuple):
            raise SystemExit(f"{self.describe()} will not take a write of {key}: {walked}. "
                             f"{_NOBODY_ELSE}")
        at, leaf = walked
        try:
            self._replace(at, leaf, key, data)
        finally:
            os.close(at)

    def _replace(self, at: int, leaf: str, key: str, data: bytes) -> None:
        try:
            linked = stat.S_ISLNK(os.stat(leaf, dir_fd=at, follow_symlinks=False).st_mode)
        except OSError:
            linked = False
        if linked:
            raise SystemExit(f"{self.describe()} holds a symlink at {key} - refusing to write "
                             f"through it. {_NOBODY_ELSE}")
        tmp = TMP_PREFIX + os.urandom(8).hex()
        refused = f"{self.describe()} will not take a write of {key}: "
        try:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600,
                         dir_fd=at)
        except OSError as exc:
            raise SystemExit(refused + why_failed(exc, "the in-flight file beside it")) from exc
        try:
            with os.fdopen(fd, "wb") as handle:
                _ = handle.write(data)
            os.rename(tmp, leaf, src_dir_fd=at, dst_dir_fd=at)
        except BaseException as exc:
            with contextlib.suppress(OSError):
                os.unlink(tmp, dir_fd=at)
            if isinstance(exc, OSError):
                raise SystemExit(refused + why_failed(exc, "the object")) from exc
            raise

    def delete(self, key: str) -> bool:
        walked = self._descend(key, create=False)
        if not isinstance(walked, tuple):
            if walked is None:
                return True
            self._skip(key, f"this machine would not say whether the delete landed ({walked})")
            return False
        at, leaf = walked
        try:
            why = _unlink_object(at, leaf)
        finally:
            os.close(at)
        if why is not None:
            self._skip(key, why)
        return why is None

    def list(self, prefix: str = "") -> builtins.list[Key]:
        found: builtins.list[str] = []
        stack = [(self.root, "")]
        while stack:
            directory, rel = stack.pop()
            for entry, key in self._entries(directory, rel):
                relevant = key.startswith(prefix) or prefix.startswith(key)
                kind = self._kind(entry, key, relevant=relevant)
                if kind == "dir":
                    stack.append((Path(entry.path), key))
                elif kind == "object":
                    found.append(key)
        return usable_keys(found, self.describe(), prefix)

    def _entries(self, directory: Path, rel: str) -> Iterator[tuple[os.DirEntry[str], str]]:
        try:
            with os.scandir(directory) as listing:
                entries = list(listing)
        except OSError as exc:
            if exc.errno not in _ABSENT:
                self._skip(rel or ".", why_failed(exc, "the directory")
                           + " - every object below it is missing from this listing")
            return
        for entry in entries:
            if not entry.name.startswith(TMP_PREFIX) and entry.name not in self.hidden:
                yield entry, f"{rel}/{entry.name}" if rel else entry.name

    def _kind(self, entry: os.DirEntry[str], key: str, *,
              relevant: bool) -> Literal["dir", "object", "skipped"]:
        try:
            info = entry.stat(follow_symlinks=False)
        except OSError as exc:
            why = None if exc.errno in _ABSENT else why_failed(exc, "the object")
        else:
            if stat.S_ISDIR(info.st_mode):
                return "dir"
            why = SYMLINK if stat.S_ISLNK(info.st_mode) else _not_an_object(info)
            if why is None:
                return "object"
        if relevant and why is not None:
            self._skip(key, why)
        return "skipped"
