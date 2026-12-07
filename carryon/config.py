"""The config file, the handpicked `carry` paths, and the guard that keeps ~/.carryon out of a
Snapshot.

The guard is by path and by identity: a path that resolves under ~/.carryon, and a file whose
(device, inode) is one of carryon's own, reached through a hard link or a link from elsewhere.
"""

import errno
import json
import os
import stat
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import BinaryIO

from carryon import fs
from carryon.model import (
    CONFIG,
    PLATFORMS,
    Adapter,
    Config,
    File,
    Tree,
    dump_config,
    parse_config,
)
from carryon.text import printable

HANDPICKED_NOTE = "handpicked - no adapter vouches for this"
WHY_STATE = "it reads carryon's own state (~/.carryon)"
WHY_OUTSIDE_HOME = "it reads a file outside $HOME"
WHY_STATE_UNANSWERED = "carryon cannot tell whether it reads its own state (~/.carryon)"


def load(home: Path) -> Config:
    """This machine's config, or the default when it has none."""
    path = fs.config_path(home)
    stored = fs.read_state_json(path)
    if stored is None:
        return Config.default()
    if isinstance(stored, fs.Refused):
        raise SystemExit(f"{path}: carryon reads its config on every command and {stored.why}")
    return parse_config(stored)


def save(cfg: Config, home: Path) -> Path:
    """Write the config, refusing anything `load` would refuse."""
    text = dump_config(cfg)
    _ = parse_config(json.loads(text))
    path = fs.config_path(home)
    fs.write_state_file(path, text)
    return path


def spellable(text: str) -> bool:
    """Whether a filesystem here can hold the name: no NUL, no lone surrogate."""
    if "\x00" in text:
        return False
    try:
        _ = text.encode("utf-8", "surrogateescape")
    except UnicodeEncodeError:
        return False
    return True


def _folded_under(inner: Path, outer: Path) -> bool:
    folded = tuple(part.casefold() for part in outer.parts)
    return tuple(part.casefold() for part in inner.parts)[:len(folded)] == folded


def lands_in_state(candidate: Path, home: Path) -> bool:
    """Whether the path resolves into ~/.carryon, folding case as APFS and NTFS do."""
    try:
        return _folded_under(Path(candidate).resolve(), fs.state_dir(home).resolve())
    except (OSError, RuntimeError, ValueError):
        return True


def stays_under_home(candidate: Path, home: Path) -> bool:
    try:
        inner, outer = Path(candidate).resolve(), Path(home).resolve()
    except (OSError, RuntimeError, ValueError):
        return False
    return inner.parts[:len(outer.parts)] == outer.parts


def spells_state(candidate: Path, home: Path) -> bool:
    """Whether the path, as spelled and without resolving it, is under ~/.carryon."""
    return _folded_under(Path(candidate), fs.state_dir(home))


@dataclass(frozen=True)
class StateIdentities:
    """(st_dev, st_ino) of every file under ~/.carryon, and the directories that would not list."""

    found: frozenset[tuple[int, int]] = frozenset()
    unreadable: tuple[tuple[str, str], ...] = ()

    @property
    def complete(self) -> bool:
        return not self.unreadable

    @property
    def why(self) -> str:
        if self.complete:
            return ""
        path, reason = self.unreadable[0]
        more = f" (and {len(self.unreadable) - 1} more)" if len(self.unreadable) > 1 else ""
        return (f"{WHY_STATE_UNANSWERED}: {printable(path)} would not list "
                f"({printable(reason)}){more}")

    def holds(self, info: os.stat_result) -> bool:
        return (info.st_dev, info.st_ino) in self.found


def state_identities(home: Path) -> StateIdentities:
    """Every file under ~/.carryon by identity. No ~/.carryon at all is a complete answer."""
    state = fs.state_dir(home)
    found: set[tuple[int, int]] = set()
    unreadable: list[tuple[str, str]] = []
    stack = [state]
    while stack:
        directory = stack.pop()
        try:
            entries = list(os.scandir(str(directory)))
        except (OSError, ValueError) as exc:
            if not (directory == state and isinstance(exc, OSError)
                    and exc.errno in {errno.ENOENT, errno.ENOTDIR}):
                unreadable.append((str(directory), fs.why_failed(exc)))
            continue
        stack += _scanned(entries, found, unreadable)
    return StateIdentities(frozenset(found), tuple(unreadable))


def _scanned(entries: list[os.DirEntry[str]], found: set[tuple[int, int]],
             unreadable: list[tuple[str, str]]) -> list[Path]:
    """Record the files among `entries`; return the directories to walk. Links are neither."""
    directories: list[Path] = []
    for entry in entries:
        try:
            info = entry.stat(follow_symlinks=False)
        except OSError as exc:
            unreadable.append((entry.path, fs.why_failed(exc)))
            continue
        if stat.S_ISDIR(info.st_mode):
            directories.append(Path(entry.path))
        elif stat.S_ISREG(info.st_mode):
            found.add((info.st_dev, info.st_ino))
    return directories


def _is_state_content(path: Path, identities: StateIdentities) -> bool:
    try:
        return identities.holds(path.stat())
    except (OSError, ValueError):
        return False


def carry_refusal(path: Path, home: Path, identities: StateIdentities | None = None, *,
                  followed: bool = True, leaves_machine: bool = True) -> str | None:
    """Why `path` may not be read into a Snapshot, or None."""
    path = Path(path)
    ids = state_identities(home) if identities is None else identities
    if not ids.complete:
        return ids.why
    try:
        is_link, is_file, is_dir = path.is_symlink(), path.is_file(), path.is_dir()
    except (OSError, ValueError):
        return None
    if (is_file and _is_state_content(path, ids)) or lands_in_state(path, home):
        return WHY_STATE
    outside = (is_link and (is_file or is_dir) and leaves_machine and followed
               and not stays_under_home(path, home))
    return WHY_OUTSIDE_HOME if outside else None


def read_carryable(path: Path, home: Path, identities: StateIdentities | None = None, *,
                   followed: bool = True, leaves_machine: bool = True,
                   ) -> tuple[bytes | None, str | None]:
    """(bytes, None) for a file a Snapshot may carry, or (None, why).

    The identity is checked again on the descriptor read, so a path swapped after the check
    cannot hand over one of carryon's own files."""
    path = Path(path)
    ids = state_identities(home) if identities is None else identities
    why = carry_refusal(path, home, ids, followed=followed, leaves_machine=leaves_machine)
    if why is not None:
        return None, why
    try:
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK), "rb") as handle:
            return _read_open(handle, ids)
    except (OSError, ValueError) as exc:
        return None, f"this machine would not read it ({fs.why_failed(exc)})"


def _read_open(handle: BinaryIO, identities: StateIdentities) -> tuple[bytes | None, str | None]:
    info = os.fstat(handle.fileno())
    if identities.holds(info):
        return None, WHY_STATE
    if not stat.S_ISREG(info.st_mode):
        return None, "it is not an ordinary file - a socket, a device or a named pipe"
    return handle.read(), None


def unsafe_reads(src: str, home: Path, identities: StateIdentities | None = None,
                 kind: str = "tree") -> list[tuple[str, str]]:
    """(home-relative path, why) for everything under `src` a Snapshot may not read."""
    home = Path(home)
    root = home / src
    ids = state_identities(home) if identities is None else identities
    if not ids.complete:
        return [(src, ids.why)]
    found = ([(src, WHY_STATE)] if lands_in_state(root, home) or _is_state_content(root, ids)
             else [])
    for path in _members(root):
        why = carry_refusal(path, home, ids,
                            followed=not (kind == "skills" and path.parent == root))
        if why is not None:
            found.append((_shown(path, home), why))
    return found


def _members(root: Path) -> list[Path]:
    try:
        return sorted(root.rglob("*")) if root.is_dir() else []
    except (OSError, ValueError):
        return []


def _shown(path: Path, home: Path) -> str:
    try:
        return path.relative_to(home).as_posix()
    except ValueError:
        return str(path)


def _unhomed(raw: str, home: Path) -> str:
    """A `carry` entry with '~' and an absolute home prefix taken off."""
    path = raw.strip().rstrip("/")
    if not spellable(path):
        raise SystemExit(f"carry: {raw!r} holds a character no filesystem can spell (a NUL or a "
                         "lone surrogate), so nothing on this machine can be read from it")
    path = path[2:] if path.startswith("~/") else "" if path == "~" else path
    if not path.startswith("/"):
        return path
    try:
        return str(Path(path).relative_to(home))
    except ValueError:
        raise SystemExit(f"carry: {raw} is outside $HOME - only paths under home can join a "
                         "Setup") from None


def _relative_to_home(raw: str, home: Path) -> str:
    parts = PurePosixPath(_unhomed(raw, home)).parts
    if ".." in parts:
        raise SystemExit(f"carry: {raw} escapes $HOME - only paths under home can join a Setup")
    if not parts:
        raise SystemExit(f"carry: {raw!r} is the entire home directory - refusing to carry it")
    path = PurePosixPath(*parts).as_posix()
    target = Path(home) / path
    why = ("leads outside $HOME - only paths under home can join a Setup"
           if not stays_under_home(target, home) else
           "is carryon's own state - the master key can live under ~/.carryon, and a Setup "
           "contains no credentials" if lands_in_state(target, home) else None)
    if why is not None:
        raise SystemExit(f"carry: {raw} {why}")
    return path


def user_adapter(cfg: Config, home: Path) -> Adapter:
    """The paths the user handpicked under `carry`, as one unvouched Adapter (ADR-0008)."""
    items: list[File | Tree] = []
    for raw in cfg.carry:
        src = _relative_to_home(raw, home)
        kind = fs.kind_of(home / src)
        if isinstance(kind, fs.Refused):
            raise SystemExit(f"carry: {printable(raw)!r}: {kind.why} - nothing can be read "
                             "from it")
        made = Tree if kind == "dir" else File
        items.append(made(src, f"handpicked/{src}", CONFIG, HANDPICKED_NOTE))
    return Adapter(key="handpicked", name="Handpicked paths", detect="",
                   verified_against="user-supplied - unvouched", items=tuple(items),
                   platforms=PLATFORMS, vouched=False)
