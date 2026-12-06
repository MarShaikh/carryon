"""Tars as the Archive stores them: packed reproducibly, and read as input (ADR-0009).

A member that escapes its root is refused before any member is read, and a tar that will not
parse is refused in a sentence: the seal proves a master key holder wrote it, so it is damage.
"""

import hashlib
import io
import os
import tarfile
from collections.abc import Iterable, Iterator
from pathlib import Path, PurePosixPath

from carryon.text import printable


class ObjectRefused(SystemExit):
    """An object the Index names and the Archive will not give up, said in a sentence."""


def member_refusal(name: str) -> str | None:
    if "\x00" in name:
        return "a name holding a NUL"
    path = PurePosixPath(name)
    if not path.parts:
        return "a name that is the root itself rather than a file under it"
    if path.is_absolute() or ".." in path.parts:
        return "a path that escapes the root it would be restored under"
    return None


def tar_members(tar_bytes: bytes, what: object = None) -> Iterator[tuple[str, bytes]]:
    """(name, bytes) of every file in an unsealed tar; ObjectRefused before any if one is bad."""
    label = printable(str(what)) if what is not None else "a stored Archive object"
    damaged = ("The seal proves a master key holder wrote those bytes, so this is damage at the "
               "Destination rather than tampering - nothing was read from it. Push it again from "
               "a machine that still holds it, or restore an earlier copy of the Archive.")
    try:
        # "r:" reads a plain tar only: pack() writes nothing else, and auto-detected compression
        # would raise outside the errors below and decompress whatever it is handed.
        with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:") as tar:
            files = [member for member in tar.getmembers() if member.isfile()]
            bad = next(((m.name, why) for m in files
                        if (why := member_refusal(m.name)) is not None), None)
            if bad is not None:
                raise ObjectRefused(f"{label} holds a member named {printable(bad[0])}, and that "
                                    f"is {bad[1]}. {damaged}")
            members = [(m.name, _extracted(tar, m)) for m in files]
    except (tarfile.TarError, OSError, ValueError, EOFError) as exc:
        why = printable(f"{type(exc).__name__}: {exc}")
        raise ObjectRefused(f"{label} opened under this Archive's key, and what came out is not "
                            f"a tar carryon can read ({why}). {damaged}") from exc
    yield from members


def _extracted(tar: tarfile.TarFile, member: tarfile.TarInfo) -> bytes:
    handle = tar.extractfile(member)
    if handle is None:
        raise tarfile.TarError(f"{member.name} holds no data")
    return handle.read()


def pack(entries: Iterable[tuple[str, bytes]]) -> bytes:
    """A tar with no owner, time or mode in it, so the same files always pack the same."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as tar:
        for rel, data in entries:
            info = tarfile.TarInfo(rel)
            info.size, info.mtime, info.mode = len(data), 0, 0o644
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            tar.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def _inside(root: Path, path: Path) -> bool:
    real_root, real = os.path.realpath(root), os.path.realpath(path)
    return real == real_root or real.startswith(real_root.rstrip(os.sep) + os.sep)


def unpack_into(tar_bytes: bytes, dst_dir: Path | str, what: object = None) -> int:
    """Write every member under `dst_dir`, which the caller made; refuse one that lands outside."""
    root = Path(dst_dir)
    written = 0
    for name, data in tar_members(tar_bytes, what):
        target = root / name
        if not _inside(root, target):
            raise ObjectRefused(f"a member of {printable(str(what))} lands outside the directory "
                                "it is being read into - refusing to write through it. Nothing "
                                "more was read from that object.")
        target.parent.mkdir(parents=True, exist_ok=True)
        _ = target.write_bytes(data)
        written += 1
    return written


def tree_hash(root: Path | str) -> str:
    """One hash over every file's path and content under `root`; links are not followed."""
    base = Path(root)
    pairs: list[tuple[str, str]] = []
    for directory, _, names in os.walk(base):
        for name in names:
            path = Path(directory, name)
            if path.is_file() and not path.is_symlink():
                pairs.append((path.relative_to(base).as_posix(),
                              hashlib.sha256(path.read_bytes()).hexdigest()))
    digest = hashlib.sha256()
    for rel, file_hash in sorted(pairs):
        digest.update(rel.encode() + b"\0" + file_hash.encode() + b"\n")
    return digest.hexdigest()


