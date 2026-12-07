"""The rules a History moves by, one set for Sessions and project memory alike (ADR-0002).

    members   a Tree's files in the Archive's canonical form, read once
    verify    the one check on anything fetched: it matches what the sealed Index records
    verdict   one rule per file: same, write, keep or conflict, with the Base deciding when
              this machine has one (ADR-0015) and the prefix rule otherwise
    land      a stored Tree laid down file by file; a diverged file stays and the Archive's
              copy is filed under ~/.carryon/conflicts/ for a person to merge

A Session diverges file by file, as its memory does: only the files neither copy extends are
filed, and the rest are unioned (CONTEXT.md: moves as a unit, is not decided as a unit).
"""

import errno
import hashlib
import os
import stat
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from carryon import config, fs, rekey, secrets, tars
from carryon.discovery import Kind, Tree
from carryon.model import Adapter, Chats

Members = dict[str, bytes]        # member path -> canonical bytes
Digests = dict[str, str]          # member path -> sha256 of its canonical bytes
Verdict = Literal["same", "write", "keep", "conflict"]
Local = bytes | Literal["absent", "unreadable"]
Maps = tuple[tuple[str, str], ...]
_SHOWN = 3  # missing files named in a push's skip line
BEHIND = "this machine's copy is behind the Archive's or has diverged - run `carryon pull` first"
DIVERGED = ("this machine's copy and the Archive's have diverged - `carryon pull` files the "
            "Archive's copy under ~/.carryon/conflicts/ for you to merge")


def digest(canonical: bytes) -> str:
    return hashlib.sha256(canonical).hexdigest()


def digests_hash(digests: Mapping[str, str]) -> str:
    """The tree hash the Index records, rebuilt from per-file digests (a Base is one)."""
    out = hashlib.sha256()
    for rel in sorted(digests):
        out.update(rel.encode() + b"\0" + digests[rel].encode() + b"\n")
    return out.hexdigest()


def tree_hash(members: Mapping[str, bytes]) -> str:
    return digests_hash({rel: digest(data) for rel, data in members.items()})


def members(tree: Tree, home: Path) -> Members | str:
    """Each file's canonical bytes, or why one would not read. The one read a push makes."""
    root = home / tree.project_dir
    identities = config.state_identities(home)
    out: Members = {}
    for rel in tree.files:
        data, why = config.read_carryable(root / rel, home, identities)
        if data is None:
            return f"{rel} could not be read ({why})"
        out[rel] = rekey.canonical(rel, data, home)
    return out


def pack(found: Members) -> tuple[bytes, list[str]]:
    """The object's plaintext, and the files the secret scanner matched (carried, encrypted)."""
    return (tars.pack(sorted(found.items())),
            [rel for rel, data in sorted(found.items()) if secrets.scan(data)])


def stored(tar_bytes: bytes, what: object) -> Members | str:
    try:
        return dict(tars.tar_members(tar_bytes, what))
    except tars.ObjectRefused as exc:
        return str(exc)


def verify(entry: Mapping[str, object], found: Members) -> str | None:
    """The one rule for anything fetched: it is the object the sealed Index records.

    A Session is checked by its main Transcript's digest, which every carryon has written; its
    tree_hash came from a second read of the files in 0.2.x and can differ from what was packed.
    """
    main, sha = entry.get("main_path"), entry.get("main_sha256")
    if isinstance(main, str) and main and isinstance(sha, str) and sha:
        return _verify_main(main, sha, found)
    expected = entry.get("tree_hash")
    if not isinstance(expected, str) or not expected:
        return "the Index records no hash for it, so nothing says this object is the current one"
    return None if tree_hash(found) == expected else (
        "the stored tree is not the version the Index records - an older copy, served back in "
        "place of the current one")


def _verify_main(main: str, sha: str, found: Members) -> str | None:
    data = found.get(main)
    if data is None:
        return (f"the stored tree holds no {main!r}, which the Index names as its main "
                "Transcript - the Destination served some other tree")
    return None if digest(data) == sha else (
        "the stored tree's main Transcript is not the one the Index records - an older copy, "
        "served back in place of the current one")


def verdict(local: Local, incoming: bytes, base: str | None) -> Verdict:
    """What happens to one file when `incoming` (canonical) meets this machine's copy."""
    if isinstance(local, str):
        return "write" if local == "absent" else "conflict"
    if local == incoming:
        return "same"
    return _moved_off(local, incoming, base) or _by_prefix(local, incoming)


def _moved_off(local: bytes, incoming: bytes, base: str | None) -> Verdict | None:
    """The Base's answer: whichever side alone moved off it wins (ADR-0015)."""
    if base is None:
        return None
    local_moved, archive_moved = digest(local) != base, digest(incoming) != base
    if local_moved == archive_moved:
        return None
    return "keep" if local_moved else "write"


def _by_prefix(local: bytes, incoming: bytes) -> Verdict:
    """A History grows: the longer copy that extends the other wins; else they diverged."""
    if incoming.startswith(local):
        return "write"
    return "keep" if local.startswith(incoming) else "conflict"


def behind(local: Members, found: Members, bases: Digests) -> str | None:
    """Why pushing `local` over the stored tree would lose something, or None."""
    missing = sorted(set(found) - set(local))
    if missing:
        more = f" and {len(missing) - _SHOWN} more" if len(missing) > _SHOWN else ""
        return (f"the Archive's copy has files this machine doesn't "
                f"({', '.join(missing[:_SHOWN])}{more}) - run `carryon pull` first")
    for rel in sorted(found):
        base = bases.get(rel)
        outcome = verdict(local[rel], found[rel], base)
        if outcome == "conflict":
            return DIVERGED
        if outcome == "write":
            return (f"another machine changed {rel} - run `carryon pull` first"
                    if base is not None and digest(local[rel]) == base else BEHIND)
    return None


def chats(agent: str, adapters: Mapping[str, Adapter]) -> Chats | None:
    adapter = adapters.get(agent)
    return next((i for i in adapter.items if isinstance(i, Chats)), None) if adapter else None


def restore_root(item: Chats, cwd: str, home: Path, maps: Maps = ()) -> Path:
    """Where a Tree recorded under `cwd` lands on this machine."""
    if item.layout == "codex-rollouts":
        return home / item.src
    return home / item.src / rekey.encode_project_dir(rekey.expand_path(cwd, home, maps))


def conflict_dir(kind: Kind, key: str, root: Path, home: Path) -> Path:
    """~/.carryon/conflicts/<uuid> for a Session, <project directory name> for memory."""
    return fs.state_dir(home) / "conflicts" / (key if kind == "sessions" else root.name)


def read_local(target: Path) -> Local:
    """The raw bytes standing at `target`, never through a link, or why there are none."""
    try:
        fd = os.open(target, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except (OSError, ValueError) as exc:
        gone = getattr(exc, "errno", None) in (errno.ENOENT, errno.ENOTDIR)
        return "absent" if gone else "unreadable"
    try:
        if stat.S_ISREG(os.fstat(fd).st_mode):
            with os.fdopen(fd, "rb", closefd=False) as handle:
                return handle.read()
    except OSError:
        return "unreadable"
    finally:
        os.close(fd)
    return "absent"  # not a file: the write refuses it by name


@dataclass
class Landed:
    """What laying one stored Tree down did, file by file (home-relative paths)."""
    written: list[str] = field(default_factory=list[str])
    kept: list[str] = field(default_factory=list[str])         # this machine's copy is ahead
    conflicted: list[str] = field(default_factory=list[str])   # member paths, filed aside
    replaced: list[str] = field(default_factory=list[str])     # backed up, then written over
    refused: list[tuple[str, str]] = field(default_factory=list[tuple[str, str]])
    owned: list[tuple[str, str]] = field(default_factory=list[tuple[str, str]])
    agreed: Digests = field(default_factory=dict[str, str])    # the Base each file now has
    filed: Digests = field(default_factory=dict[str, str])     # what file_aside wrote


@dataclass(frozen=True)
class Landing:
    root: Path
    home: Path
    backups: Path        # this run's backup directory under ~/.carryon/backups
    maps: Maps = ()
    apply: bool = True


def rel_to_home(path: Path, home: Path) -> str:
    try:
        return path.relative_to(home).as_posix()
    except ValueError:
        return str(path)


def _backup(raw: bytes, target: Path, at: Landing) -> str | None:
    """Save the copy a write is about to replace; None once it is saved, or why not."""
    try:
        under = at.backups.relative_to(fs.state_dir(at.home)).parts
    except ValueError:
        return "the backup would land outside ~/.carryon"
    room = fs.state_write_path(at.home, *under, *Path(rel_to_home(target, at.home)).parts)
    if isinstance(room, fs.Refused):
        return room.why
    return fs.write_state_bytes(room, raw, policy="new")


def _write(member: str, data: bytes, raw: bytes, at: Landing) -> str | None:
    """Write one file; None, or why it was not. `raw` is a local copy to back up first."""
    target = at.root / member
    if raw:  # a local copy this one does not extend: keep it recoverable first
        why = _backup(raw, target, at)
        if why is not None:
            return (f"{why}. Nothing was replaced - a pull writes over a changed file only "
                    "where the copy it makes first is recoverable")
    return fs.write_owned(target, rekey.expanded(member, data, at.home, at.maps), at.home)


def _decide(member: str, data: bytes, target: Path, base: str | None,
            at: Landing) -> tuple[Verdict, bytes]:
    """The verdict for one file, and the raw local bytes a write would have to back up."""
    raw = read_local(target)
    if not isinstance(raw, bytes):
        return verdict(raw, data, base), b""
    local = rekey.canonical(member, raw, at.home)
    outcome = verdict(local, data, base)
    return outcome, raw if outcome == "write" and not data.startswith(local) else b""


def land(found: Members, bases: Digests, at: Landing) -> Landed:
    """Lay `found` down under `at.root`, one verdict per file.

    A member whose name lands in ~/.carryon was composed by whoever sealed the tar, which takes
    the master key: there is no honest reading of it, so the whole tree is refused unwritten.
    """
    _refuse_names(found, at.root, at.home, into_state=False)
    landed = Landed()
    for member, data in sorted(found.items()):
        target = at.root / member
        owner = fs.held_by(target, at.home)
        if owner is not None:
            landed.owned.append((rel_to_home(target, at.home), owner))
            continue
        outcome, raw = _decide(member, data, target, bases.get(member), at)
        if outcome == "conflict":
            landed.conflicted.append(member)
        elif outcome != "write":
            if outcome == "keep":
                landed.kept.append(rel_to_home(target, at.home))
            landed.agreed[member] = digest(data)
        else:
            _wrote(landed, member, data, raw, at)
    return landed


def _wrote(landed: Landed, member: str, data: bytes, raw: bytes, at: Landing) -> None:
    rel = rel_to_home(at.root / member, at.home)
    why = _write(member, data, raw, at) if at.apply else None
    if why is not None:
        landed.refused.append((rel, why))
        return
    landed.written.append(rel)
    if at.apply:
        landed.agreed[member] = digest(data)
        if raw:
            landed.replaced.append(rel)


def _refuse_names(names: Iterable[str], root: Path, home: Path, *, into_state: bool) -> None:
    """Refuse a whole tree, before any of it is written, over a name only its sealer chose.

    tars.tar_members refuses these when it reads an object; this is the same rule where the
    writing happens. A name that lands in ~/.carryon (outside conflicts/) took the master key to
    compose, so there is no honest reading of it.
    """
    for member in names:
        why = tars.member_refusal(member)
        if why is None and not into_state and config.spells_state(root / member, home):
            why = ("it lands in carryon's own state (~/.carryon), where the master key and the "
                   "config naming the Destination live - a restored History never writes there")
        if why is not None:
            raise SystemExit(f"refusing tar member {member!r}: {why}")


ALREADY_FILED = ("a copy an earlier pull filed there is still waiting, and this one does not "
                 "extend it - merge that one, run `carryon resolve <path> --apply`, then pull "
                 "again")


def file_aside(found: Members, names: list[str], into: Path, at: Landing) -> Landed:
    """Write the Archive's copies of the conflicted files under ~/.carryon/conflicts/.

    The same rules one directory over: never through a link (ADR-0007), and a copy already
    filed there is someone's to merge, replaced only by one that extends it. `filed` records
    only what is on disk there now, since resolve takes it for the Base.
    """
    _refuse_names(names, into, at.home, into_state=True)
    landed = Landed()
    for member in names:
        _file_one(member, found[member], into / member, at, landed)
    return landed


def _file_one(member: str, data: bytes, target: Path, at: Landing, landed: Landed) -> None:
    rel = rel_to_home(target, at.home)
    owner = fs.held_by(target, fs.state_dir(at.home))
    if owner is not None:
        landed.owned.append((rel, owner))
        return
    there = read_local(target)
    if isinstance(there, bytes):
        there = rekey.canonical(member, there, at.home)
    outcome = verdict(there, data, None)
    if outcome not in ("same", "write"):  # unreadable, ahead, or another divergence
        landed.refused.append((rel, ALREADY_FILED))
        return
    if outcome == "write" and at.apply:
        why = fs.write_owned(target, rekey.expanded(member, data, at.home, at.maps),
                             fs.state_dir(at.home))
        if why is not None:
            landed.refused.append((rel, why))
            return
        landed.written.append(rel)
    landed.filed[member] = digest(data)
