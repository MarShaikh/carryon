"""The config file, the handpicked `carry` paths, and the guard that keeps ~/.carryon out of a Snapshot.

The guard (carry_refusal and the functions it uses) is replaced when the History and Setup engines
are (docs/simplify-plan.md, abstraction 9).
"""

from __future__ import annotations

import errno
import json
import os
import pathlib
import stat

from . import fs
from .model import CONFIG, PLATFORMS, Adapter, Config, File, Tree, dump_config, parse_config
from .text import printable

HANDPICKED_NOTE = "handpicked - no adapter vouches for this"


def load(home: pathlib.Path) -> Config:
    """This machine's config, or the default when it has none."""
    path = fs.config_path(home)
    stored = fs.read_state_json(path)
    if stored is None:
        return Config.default()
    if isinstance(stored, fs.Refused):
        raise SystemExit(f"{path}: carryon reads its config on every command and {stored.why}")
    return parse_config(stored)


def save(cfg: Config, home: pathlib.Path) -> pathlib.Path:
    """Write the config, refusing anything `load` would refuse."""
    text = dump_config(cfg)
    parse_config(json.loads(text))
    path = fs.config_path(home)
    fs.write_state_file(path, text)
    return path


def spellable(text: str) -> bool:
    if "\x00" in text:
        return False
    try:
        text.encode("utf-8", "surrogateescape")
    except UnicodeEncodeError:
        return False
    return True


def lands_in_state(candidate: pathlib.Path, home: pathlib.Path) -> bool:
    state = fs.state_dir(home)
    try:
        resolved = pathlib.Path(candidate).resolve()
        state = state.resolve()
    except (OSError, RuntimeError, ValueError):
        return True
    inner = tuple(part.casefold() for part in resolved.parts)
    outer = tuple(part.casefold() for part in state.parts)
    return inner[:len(outer)] == outer


def stays_under_home(candidate: pathlib.Path, home: pathlib.Path) -> bool:
    try:
        inner = pathlib.Path(candidate).resolve()
        outer = pathlib.Path(home).resolve()
    except (OSError, RuntimeError, ValueError):
        return False
    return inner.parts[:len(outer.parts)] == outer.parts


def spells_state(candidate: pathlib.Path, home: pathlib.Path) -> bool:
    inner = tuple(part.casefold() for part in pathlib.Path(candidate).parts)
    outer = tuple(part.casefold() for part in fs.state_dir(home).parts)
    return inner[:len(outer)] == outer


WHY_STATE = "it reads carryon's own state (~/.carryon)"
WHY_OUTSIDE_HOME = "it reads a file outside $HOME"
WHY_STATE_UNANSWERED = "carryon cannot tell whether it reads its own state (~/.carryon)"


class StateIdentities(frozenset):
    """(st_dev, st_ino) of every file under ~/.carryon, and the directories that would not list."""

    def __new__(cls, pairs=(), unreadable=()):
        self = super().__new__(cls, pairs)
        self.unreadable = tuple(unreadable)
        return self

    @property
    def complete(self) -> bool:
        return not self.unreadable

    @property
    def why(self) -> str:
        if self.complete:
            return ""
        path, reason = self.unreadable[0]
        more = (f" (and {len(self.unreadable) - 1} more)"
                if len(self.unreadable) > 1 else "")
        return (f"{WHY_STATE_UNANSWERED}: {printable(str(path))} would not "
                f"list ({printable(reason)}){more}")


def state_identities(home: pathlib.Path) -> StateIdentities:
    found, unreadable = set(), []
    state = fs.state_dir(home)
    stack = [state]
    while stack:
        directory = stack.pop()
        try:
            entries = list(os.scandir(str(directory)))
        except (OSError, ValueError) as exc:
            if (directory == state
                    and getattr(exc, "errno", None) in (errno.ENOENT, errno.ENOTDIR)):
                continue
            unreadable.append((directory, fs.why_failed(exc)))
            continue
        for entry in entries:
            try:
                info = entry.stat(follow_symlinks=False)
            except OSError as exc:
                unreadable.append((entry.path, fs.why_failed(exc)))
                continue
            if stat.S_ISLNK(info.st_mode):
                continue
            if stat.S_ISDIR(info.st_mode):
                stack.append(pathlib.Path(entry.path))
            elif stat.S_ISREG(info.st_mode):
                found.add((info.st_dev, info.st_ino))
    return StateIdentities(found, unreadable)


def state_unanswered(identities):
    if identities is None or getattr(identities, "complete", True):
        return None
    return identities.why


def _is_state_content(path: pathlib.Path, identities) -> bool:
    if not identities:
        return False
    try:
        st = path.stat()
    except (OSError, ValueError):
        return False
    return (st.st_dev, st.st_ino) in identities


def carry_refusal(path: pathlib.Path, home: pathlib.Path,
                  identities: StateIdentities | None = None,
                  followed: bool = True, leaves_machine: bool = True) -> str | None:
    """Why `path` may not be read into a Snapshot, or None."""
    path = pathlib.Path(path)
    if identities is None:
        identities = state_identities(home)
    unanswered = state_unanswered(identities)
    if unanswered is not None:
        return unanswered
    try:
        is_link = path.is_symlink()
        is_file = path.is_file()
        is_dir = path.is_dir()
    except (OSError, ValueError):
        return None
    if is_file and _is_state_content(path, identities):
        return WHY_STATE
    if lands_in_state(path, home):
        return WHY_STATE
    if not is_link or not (is_file or is_dir):
        return None
    if leaves_machine and followed and not stays_under_home(path, home):
        return WHY_OUTSIDE_HOME
    return None


def read_carryable(path: pathlib.Path, home: pathlib.Path,
                   identities: StateIdentities | None = None, followed: bool = True,
                   leaves_machine: bool = True) -> tuple[bytes | None, str | None]:
    """(bytes, None) for a file a Snapshot may carry, or (None, why)."""
    path = pathlib.Path(path)
    if identities is None:
        identities = state_identities(home)
    why = carry_refusal(path, home, identities, followed, leaves_machine)
    if why is not None:
        return None, why
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    except (OSError, ValueError) as exc:
        return None, f"this machine would not read it ({fs.why_failed(exc)})"
    try:
        with os.fdopen(fd, "rb") as handle:
            info = os.fstat(handle.fileno())
            if (info.st_dev, info.st_ino) in identities:
                return None, WHY_STATE
            if not stat.S_ISREG(info.st_mode):
                return None, ("it is not an ordinary file - a socket, a "
                              "device or a named pipe")
            return handle.read(), None
    except OSError as exc:
        return None, f"this machine would not read it ({fs.why_failed(exc)})"


def unsafe_reads(src: str, home: pathlib.Path, identities: StateIdentities | None = None,
                 kind: str = "tree") -> list[tuple[str, str]]:
    """(home-relative path, why) for everything under `src` a Snapshot may not read."""
    home = pathlib.Path(home)
    root = home / src
    if identities is None:
        identities = state_identities(home)
    found = []
    unanswered = state_unanswered(identities)
    if unanswered is not None:
        return [(src, unanswered)]
    if lands_in_state(root, home) or _is_state_content(root, identities):
        found.append((src, WHY_STATE))
    try:
        members = sorted(root.rglob("*")) if root.is_dir() else []
    except (OSError, ValueError):
        members = []
    for path in members:
        followed = not (kind == "skills" and path.parent == root)
        why = carry_refusal(path, home, identities, followed)
        if why is None:
            continue
        try:
            rel = path.relative_to(home).as_posix()
        except ValueError:
            rel = str(path)
        found.append((rel, why))
    return found


def _relative_to_home(raw: str, home: pathlib.Path) -> str:
    path = raw.strip().rstrip("/")
    if not spellable(path):
        raise SystemExit(
            f"carry: {raw!r} holds a character no filesystem can spell (a NUL "
            "or a lone surrogate), so nothing on this machine can be read "
            "from it")
    if path.startswith("~/"):
        path = path[2:]
    elif path == "~":
        path = ""
    if path.startswith("/"):
        try:
            path = str(pathlib.Path(path).relative_to(home))
        except ValueError:
            raise SystemExit(
                f"carry: {raw} is outside $HOME - only paths under home can "
                "join a Setup") from None
    parts = pathlib.PurePosixPath(path).parts
    if ".." in parts:
        raise SystemExit(f"carry: {raw} escapes $HOME - only paths under "
                         "home can join a Setup")
    if not parts:
        raise SystemExit(f"carry: {raw!r} is the entire home directory - "
                         "refusing to carry it")
    path = pathlib.PurePosixPath(*parts).as_posix()
    if not stays_under_home(pathlib.Path(home) / path, home):
        raise SystemExit(
            f"carry: {raw} leads outside $HOME - only paths under home can "
            "join a Setup")
    if lands_in_state(pathlib.Path(home) / path, home):
        raise SystemExit(
            f"carry: {raw} is carryon's own state - the master key can live "
            "under ~/.carryon, and a Setup contains no credentials")
    return path


def user_adapter(cfg: Config, home: pathlib.Path) -> Adapter:
    """The paths the user handpicked under `carry`, as one unvouched Adapter (ADR-0008)."""
    items = []
    for raw in cfg.carry:
        src = _relative_to_home(raw, home)
        kind = fs.kind_of(home / src)
        if isinstance(kind, fs.Refused):
            raise SystemExit(f"carry: {printable(raw)!r}: {kind.why} - nothing can be read "
                             "from it")
        made = Tree if kind == "dir" else File
        items.append(made(src, f"handpicked/{src}", CONFIG, HANDPICKED_NOTE))
    return Adapter(
        key="handpicked",
        name="Handpicked paths",
        detect="",
        verified_against="user-supplied - unvouched",
        items=tuple(items),
        platforms=PLATFORMS,
        vouched=False,
    )
