"""Reading and writing files that may not be carryon's (ADR-0007): a link is someone else's.

Every answer comes from os.stat/os.lstat, never from pathlib's exists()/is_dir(), which swallow
a different set of errors on each Python (#50).
"""

import errno
import json
import os
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, TypeAlias, TypeVar

from .model import is_object
from .text import printable

# owned: refuse links and hard links; force: write through them; new: O_EXCL
Policy: TypeAlias = Literal["owned", "force", "new"]
T = TypeVar("T")
Kind: TypeAlias = Literal["absent", "dir", "file", "other"]

HARD_LINK_OWNER = "a hard link"
NOT_ORDINARY_OWNER = "a non-regular file"
WHY_NOT_ORDINARY = "not a regular file"
HARD_LINK_AT_STATE = ("file has another hard link; remove or move it aside before carryon writes "
                      "here")
_ABSENT = frozenset({errno.ENOENT, errno.ENOTDIR})


@dataclass(frozen=True)
class Refused:
    why: str


def why_failed(exc: Exception) -> str:
    return (exc.strerror if isinstance(exc, OSError) else None) or str(exc)


def _stat(path: Path, *, follow: bool) -> os.stat_result | None:
    """The stat of `path`, or None when nothing stands there."""
    try:
        return path.stat(follow_symlinks=follow)
    except OSError as exc:
        if exc.errno in _ABSENT:
            return None
        raise


def kind_of(path: Path, *, follow: bool = True) -> Kind | Refused:
    """What stands at `path`, or why this machine will not say."""
    try:
        info = _stat(path, follow=follow)
    except (OSError, ValueError) as exc:
        return Refused(f"cannot inspect ({why_failed(exc)})")
    if info is None:
        return "absent"
    if stat.S_ISDIR(info.st_mode):
        return "dir"
    return "file" if stat.S_ISREG(info.st_mode) else "other"


def state_dir(home: str | Path) -> Path:
    return Path(home) / ".carryon"


def config_path(home: str | Path) -> Path:
    return state_dir(home) / "config.json"


def _is_link(path: Path) -> bool:
    info = _stat(path, follow=False)
    return info is not None and stat.S_ISLNK(info.st_mode)


def _owning_link(target: Path, root: Path) -> Path | None:
    """The first symlink from `root` down to `target`, or `target` itself if it is one."""
    try:
        parts = target.relative_to(root).parts
    except ValueError:
        return target if _is_link(target) else None
    walks = (root.joinpath(*parts[: n + 1]) for n in range(len(parts)))
    return next((walk for walk in walks if _is_link(walk)), None)


def _leaf_owner(info: os.stat_result | None) -> str | None:
    if info is None or stat.S_ISDIR(info.st_mode):
        return None
    if not stat.S_ISREG(info.st_mode):
        return NOT_ORDINARY_OWNER
    return HARD_LINK_OWNER if info.st_nlink > 1 else None


def held_by(target: Path, root: Path) -> str | None:
    """What other than carryon holds `target`, judged from `root` down, or None."""
    try:
        link = _owning_link(target, root)
        return str(link.resolve()) if link is not None else _leaf_owner(
            _stat(target, follow=False))
    except (OSError, RuntimeError, ValueError) as exc:
        return f"cannot inspect ({exc})"


def refusal(owner: str) -> str:
    return f"managed externally ({printable(owner)}); carryon does not write through it"


def plan(
    writes: list[tuple[Path, T]], home: Path, *, force: bool
) -> tuple[list[tuple[Path, T]], list[tuple[Path, T, str]]]:
    """Split (target, source) writes into those to do and those something else holds."""
    held = [(t, s, held_by(t, home)) for t, s in writes]
    skip = [(t, s, owner) for t, s, owner in held if owner is not None and not force]
    return [(t, s) for t, s, owner in held if owner is None or force], skip


def _would_not_take(exc: Exception) -> str:
    return f"cannot write ({why_failed(exc)})"


def _chmod_to(mode: int | Path | None) -> int | None:
    if not isinstance(mode, Path):
        return mode
    try:
        return mode.stat().st_mode & 0o777
    except OSError:
        return None


def _leaf_refusal(fd: int, chmod: int | None, policy: Policy) -> str | None:
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            return refusal(NOT_ORDINARY_OWNER)
        if info.st_nlink > 1 and policy != "force":
            return refusal(HARD_LINK_OWNER)
        if chmod is not None:
            os.fchmod(fd, chmod)
        os.ftruncate(fd, 0)
    except OSError as exc:
        return _would_not_take(exc)
    return None


def _open_leaf(target: Path, chmod: int | None, policy: Policy) -> int | str:
    flags = os.O_WRONLY | os.O_CREAT | os.O_NONBLOCK
    flags |= 0 if policy == "force" else os.O_NOFOLLOW
    flags |= os.O_EXCL if policy == "new" else 0
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(target, flags, 0o666 if chmod is None else chmod)
    except (OSError, RuntimeError, ValueError) as exc:
        return _would_not_take(exc)
    why = _leaf_refusal(fd, chmod, policy)
    if why is not None:
        os.close(fd)
        return why
    return fd


def write_owned(
    target: Path, data: bytes, root: Path, *, mode: int | Path | None = None,
    policy: Policy = "owned",
) -> str | None:
    """Put `data` at `target`, or say why not. `mode` sets the file's mode, or copies another's."""
    owner = held_by(target, root)
    if owner is not None and policy != "force":
        return refusal(owner)
    fd = _open_leaf(target, _chmod_to(mode), policy)
    if isinstance(fd, str):
        return fd
    try:
        with os.fdopen(fd, "wb") as handle:
            _ = handle.write(data)
    except OSError as exc:
        return _would_not_take(exc)
    return None


def write_state_bytes(path: Path, data: bytes, *, policy: Policy = "owned") -> str | None:
    """Write one of carryon's own files at mode 0600, judged from its own directory."""
    why = write_owned(path, data, path.parent, mode=0o600, policy=policy)
    if why is None:
        return None
    if HARD_LINK_OWNER in why:
        return HARD_LINK_AT_STATE
    return (f"cannot write carryon state here ({why}); remove or move any symlink aside")


def write_state_file(path: Path, text: str) -> None:
    why = write_state_bytes(path, text.encode())
    if why is not None:
        raise SystemExit(f"{path}: {why}")


def state_write_path(home: str | Path, *parts: str, directory: bool = False) -> Path | Refused:
    """A path under ~/.carryon with every directory above it made, none of them a link."""
    path = state = state_dir(home)
    for index, part in enumerate(parts):
        if part in ("", ".", "..") or "/" in part or "\x00" in part:
            return Refused(f"invalid state path component {printable(part)!r}")
        path /= part
        owner = held_by(path, state)
        if owner is not None:
            return Refused(f"cannot write in ~/.carryon: {printable(str(path))} is managed "
                           f"externally ({printable(owner)}); move the link aside")
        if index < len(parts) - 1 or directory:
            why = _make_dir(path)
            if why is not None:
                return why
    return path


def _make_dir(path: Path) -> Refused | None:
    try:
        path.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        return Refused(f"cannot create directory {printable(str(path))} ({why_failed(exc)})")
    return None


def read_state_bytes(path: Path) -> bytes | Refused | None:
    """One of carryon's own files; None when there is none. Never blocks on a fifo."""
    if kind_of(path, follow=False) == "absent":
        return None
    kind = kind_of(path)
    if kind != "file":
        return kind if isinstance(kind, Refused) else Refused(WHY_NOT_ORDINARY)
    try:
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK), "rb") as handle:
            regular = stat.S_ISREG(os.fstat(handle.fileno()).st_mode)
            return handle.read() if regular else Refused(WHY_NOT_ORDINARY)
    except (OSError, ValueError) as exc:
        return Refused(f"cannot read ({why_failed(exc)})")


def read_state_json(path: Path) -> dict[str, object] | Refused | None:
    """One of carryon's own JSON objects; None when there is none."""
    raw = read_state_bytes(path)
    if not isinstance(raw, bytes):
        return raw
    try:
        loaded: object = json.loads(raw.decode())
    except (ValueError, RecursionError) as exc:
        return Refused(f"invalid JSON ({exc})")
    if not is_object(loaded):
        return Refused("expected a JSON object")
    return loaded
