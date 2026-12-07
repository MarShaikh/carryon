"""A stored Setup, read as input: which one a pull may use, and where each item may land.

Every name here comes out of the Destination: a machine name from its listing, a MANIFEST path,
a member of the sealed tree. A key holder wrote them (ADR-0014), and still a pull writes only to
paths an Adapter on this machine declares, never into ~/.carryon, and names each one it refuses.
"""

import hmac
from collections.abc import Collection, Mapping
from pathlib import Path, PurePosixPath
from typing import Final

from carryon import archive, config, fs
from carryon import manifest as mf
from carryon.destinations import Destination
from carryon.entries import SetupEntry
from carryon.model import NAME_MAX, Adapter, Chats, Skills, Tree, machine_name_refusal
from carryon.text import printable

OWN_FILES: Final = ("MANIFEST.json", "RESTORE.md", archive.SETUP_STAMP_NAME)
PATH_MAX: Final = 1024


def stale(stamp: str, entry: SetupEntry | None) -> bool:
    """Whether a stored Setup is not the one the Index records (ADR-0014). An empty stamp
    matches nothing; compare_digest raises on a str that is not ASCII, so bytes it is."""
    return entry is None or not entry.stamp or not hmac.compare_digest(
        stamp.encode("utf-8", "surrogatepass"), entry.stamp.encode("utf-8", "surrogatepass"))


# --- which stored Setup ---------------------------------------------------------


def _vouched(index: archive.Index, machines: Collection[str]) -> dict[str, str]:
    """{machine in the Archive: the Index name vouching for it}. A case-folding filesystem can
    hand a Setup back under another case, so a sole case-insensitive match vouches too."""
    vouched = {m: m for m in machines if m in index.setups}
    for name in index.setups:
        renamed = [m for m in machines if m.casefold() == name.casefold() and m not in vouched]
        if name not in machines and len(renamed) == 1:
            vouched[renamed[0]] = name
    return vouched


def catalogue(dest: Destination, index: archive.Index
              ) -> tuple[dict[str, SetupEntry | None], list[tuple[str, str]]]:
    """({machine: its Index entry, or None when none vouches for it}, [(machine, refused)])."""
    suffix = ".tar.enc"
    machines = {key[len(archive.SETUPS_PREFIX):-len(suffix)]
                for key in dest.list(archive.SETUPS_PREFIX) if key.endswith(suffix)}
    vouched = _vouched(index, machines)
    setups: dict[str, SetupEntry | None] = {}
    refused: list[tuple[str, str]] = []
    for machine in sorted(machines):
        why = (machine_name_refusal(machine) if machine
               else "the Archive holds a Setup key with no machine name in it")
        if why is not None:
            refused.append((machine, why))
        else:
            setups[machine] = index.setups[vouched[machine]] if machine in vouched else None
    return setups, refused


def choose(setups: Mapping[str, SetupEntry | None]) -> tuple[str | None, list[str]]:
    """(the vouched machine pushed last, or None; the machines left unrestored)."""
    vouched = {m: e for m, e in setups.items() if e is not None}
    if not vouched:
        return None, sorted(setups)
    source = max(vouched, key=lambda m: vouched[m].pushed_at)
    return source, sorted(set(setups) - set(vouched))


def no_source(setups: Collection[str], index: archive.Index) -> str:
    held = ", ".join(printable(m) for m in sorted(setups))
    again = " Push a Setup from a machine with the master key, then pull again."
    if index.setups:
        missing = ", ".join(printable(m) for m in sorted(index.setups))
        return (f"Setup: not restored - the Index records Setup pushes for {missing}, but the "
                f"Archive holds none of them, only {held}, which no master key holder pushed."
                + again)
    if not index.absent:
        return (f"Setup: not restored - the Archive holds Setups for {held}, but the Index "
                "records no Setup push, so none of them is vouched for." + again)
    some, which = (("a Setup", "whether it is current") if len(setups) == 1
                   else ("Setups", "which of them is current"))
    return (f"Setup: not restored - the Archive holds {some} for {held} but no Index, and this "
            f"machine has never read one there, so nothing says {which}." + again)


def freshness(stored: Mapping[str, bytes], source: str, entry: SetupEntry) -> str | None:
    """Why the stored Setup is not the one the Index vouches for, or None."""
    stamped = archive.read_stamp(stored.get(archive.SETUP_STAMP_NAME))
    head = f"the stored Setup for machine '{printable(source)}' "
    tail = " Push the Setup again from a machine with the master key."
    if stamped is None:
        return f"{head}has no freshness stamp, so nothing says it is the current one.{tail}"
    if stale(stamped["stamp"], entry):
        return (f"{head}is an older one (pushed "
                f"{printable(stamped['pushed_at'] or 'at no recorded time')}) than the Index "
                f"records as current ({printable(entry.pushed_at or 'no time')}).{tail}")
    return None


# --- pull: where each stored item may land -----------------------------------------------------


def _relative(raw: str) -> PurePosixPath | None:
    """`raw` as a relative path with no '..' that every filesystem here can hold, or None."""
    def too_long(text: str) -> bool:
        return len(text.encode("utf-8", "surrogateescape")) > NAME_MAX
    if not raw.strip() or raw.startswith("/") or "\\" in raw or not config.spellable(raw):
        return None
    path = PurePosixPath(raw)
    if (len(raw.encode("utf-8", "surrogateescape")) > PATH_MAX or not path.parts
            or ".." in path.parts or any(too_long(part) for part in path.parts)):
        return None
    return path


def _declared(adapters: Mapping[str, Adapter]) -> tuple[set[str], set[str]]:
    """(files, trees) the Adapters here declare: a Setup fills those in and names no others."""
    files: set[str] = set()
    trees: set[str] = set()
    for item in (i for a in adapters.values() for i in a.items if not isinstance(i, Chats)):
        if (rel := _relative(item.src)) is not None:
            (trees if isinstance(item, Tree | Skills) else files).add(rel.as_posix())
    return files, trees


def _target(src: str, home: Path, declared: tuple[set[str], set[str]]) -> Path | fs.Refused:
    rel = _relative(src)
    if rel is None:
        return fs.Refused("src is not a relative path under $HOME - absolute paths and '..' "
                          "are refused")
    target, posix, (files, trees) = home / rel, rel.as_posix(), declared
    why = ("src assembles into a path longer than this machine's syscalls take"
           if _too_long(target) else
           "src is carryon's own state - a Setup never writes there"
           if config.lands_in_state(target, home) else
           "src is not a path any adapter on this machine declares - a Setup fills in the "
           "paths this machine already carries, it does not name new ones"
           if posix not in files and not any(posix == t or posix.startswith(t + "/")
                                             for t in trees) else None)
    return target if why is None else fs.Refused(why)


def _too_long(path: Path) -> bool:
    return len(str(path).encode("utf-8", "surrogateescape")) > PATH_MAX


def _packed(dst: str) -> str | fs.Refused:
    rel = _relative(dst)
    if rel is None:
        return fs.Refused("dst is not a relative path inside the stored Setup - absolute paths, "
                          "'..' and names no filesystem can hold are refused")
    if rel.as_posix() in OWN_FILES:
        return fs.Refused("dst names one of carryon's own files in the stored Setup, which is "
                          "bookkeeping about the Setup rather than content any item carries")
    return rel.as_posix()


def _lands(target: Path, item: mf.Record, dst: str, stored: Mapping[str, bytes], home: Path,
           ) -> tuple[list[tuple[Path, str]], list[tuple[str, str]]]:
    """(where, stored path) for each file an item restores; (member, why) for each it will not.

    A file item restores the one stored file at its dst, a tree item the files under it, so a
    MANIFEST cannot pour a tree into a path this machine carries as a single file."""
    tree = item.kind in {"tree", "skills"}
    members = (sorted(rel for rel in stored if rel.startswith(dst + "/")) if tree
               else [dst] if dst in stored else [])
    if not members:
        return [], [("", (f"the stored Setup holds no such {'directory' if tree else 'file'} - it "
                         "was removed from the Destination, or the MANIFEST names one that "
                         "never existed"))]
    if not tree:
        return [(target, dst)], []
    writes: list[tuple[Path, str]] = []
    refused: list[tuple[str, str]] = []
    for rel in members:
        sub = _relative(rel[len(dst) + 1:])
        landing = target if sub is None else target / sub
        why = ("the member's name is not a relative path every filesystem here can hold"
               if sub is None else
               "the member assembles into a path longer than this machine's syscalls take"
               if _too_long(landing) else
               "the member lands in carryon's own state - a Setup never writes there, --force "
               "included" if config.lands_in_state(landing, home) else None)
        if why is None:
            writes.append((landing, rel))
        else:
            refused.append((f" member='{printable(PurePosixPath(rel).name)}'", why))
    return writes, refused


def writes(manifest: mf.Manifest, stored: Mapping[str, bytes], home: Path,
           adapters: Mapping[str, Adapter], categories: Collection[str],
           ) -> tuple[list[tuple[Path, str]], list[tuple[str, str]]]:
    """(target, stored path) for each file a pull writes; (item, why) for each it will not."""
    declared = _declared(adapters)
    writes: list[tuple[Path, str]] = []
    refused: list[tuple[str, str]] = []
    for key, agent in sorted(manifest.agents.items()):
        for item in (i for i in agent.items if i.category in categories):
            label = (f"{printable(key)} src={printable(repr(item.src))} "
                     f"dst={printable(repr(item.dst))}")
            target, packed = _target(item.src, home, declared), _packed(item.dst)
            if isinstance(target, fs.Refused) or isinstance(packed, fs.Refused):
                refused.append((label, next(r.why for r in (target, packed)
                                            if isinstance(r, fs.Refused))))
                continue
            lands, bad = _lands(target, item, packed, stored, home)
            writes += lands
            refused += [(label + member, why) for member, why in bad]
    return writes, refused
