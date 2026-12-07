"""The History half of push and pull: one loop each, over Sessions and project memory alike.

push   every Tree whose hash the Index does not record is fetched and compared first: a push
       never lays this machine's copy over a newer or diverged one (`history.behind`)
pull   every Index entry whose hash this machine does not hold is fetched, checked against the
       Index (`history.verify`) and laid down file by file (`history.land`)

Each returns what it did as data; `push_lines` and `pull_lines` turn that into the report.
The Setup half, the lock, the State and the Index seal stay with the command (sync.py).
"""

import hashlib
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

from carryon import archive, history, rekey
from carryon.destinations import Destination
from carryon.discovery import Found, Kind, Tree
from carryon.history import Digests, Members
from carryon.model import Adapter, Chats
from carryon.text import counted, printable

KINDS: tuple[Kind, Kind] = ("sessions", "projects")
NOUNS = {"sessions": ("Session", "Sessions"), "projects": ("project memory", "project memories")}
UNREADABLE_RECORD = ("this machine can't read the Archive's record for it, so there is nothing "
                     "to compare against")


@dataclass(frozen=True)
class Leg:
    """What both loops share: where they read and write, and whether they do."""
    dest: Destination
    master: bytes
    index: archive.Index
    home: Path
    apply: bool


@dataclass
class Tally:
    moved: int = 0       # pushed or pulled (or would be, on a dry run)
    unchanged: int = 0
    other: int = 0       # push: skipped; pull: this machine's copy is ahead


@dataclass
class Pushed:
    tally: dict[Kind, Tally] = field(default_factory=lambda: {k: Tally() for k in KINDS})
    skips: dict[Kind, list[tuple[str, str]]] = field(
        default_factory=lambda: {k: list[tuple[str, str]]() for k in KINDS})
    credentials: list[str] = field(default_factory=list[str])
    agreed: dict[str, Digests] = field(default_factory=dict[str, Digests])  # Bases, by cwd
    changed: bool = False


def _digests(found: Members) -> Digests:
    return {rel: history.digest(data) for rel, data in found.items()}


def _fetch(leg: Leg, kind: Kind, key: str, entry: Mapping[str, object]) -> Members | str:
    """The stored tree the Index names, checked against the Index; or why it is not usable."""
    get = archive.get_session if kind == "sessions" else archive.get_project
    try:
        found = history.stored(get(leg.dest, leg.master, key, entry.get("object")),
                               entry.get("object"))
    except archive.ObjectRefused as exc:
        return str(exc)
    if isinstance(found, str):
        return found
    return history.verify(entry, found) or found


def _meta(tree: Tree, found: Members, machine: str, now: str, home: Path) -> archive.Entry:
    meta: archive.Entry = {"agent": tree.agent, "machine": machine,
                           "tree_hash": history.tree_hash(found), "pushed_at": now}
    if tree.kind == "sessions":  # the fields 0.2.x reads, so the format does not move
        main = found.get(tree.main, b"")
        meta.update(cwd=rekey.canon_path(tree.cwd, home) if tree.cwd else None,
                    main_path=tree.main, main_size=len(main),
                    main_sha256=hashlib.sha256(main).hexdigest())
    return meta


def _push_skip(leg: Leg, tree: Tree, found: Members, bases: Digests) -> str | None:
    """Why this Tree must not be pushed now, or None."""
    if tree.key in {r.key for r in leg.index.refused if r.catalogue == tree.kind}:
        return UNREADABLE_RECORD
    entry = leg.index.catalogue(tree.kind).get(tree.key)
    if entry is None:
        return None
    stored = _fetch(leg, tree.kind, tree.key, entry)
    if isinstance(stored, str):
        return (f"couldn't fetch the Archive's copy to compare ({stored}) - nothing was "
                "overwritten; check the Destination")
    return history.behind(found, stored, bases)


def _push_one(leg: Leg, tree: Tree, bases: Mapping[str, Digests], out: Pushed,
              stamp: tuple[str, str]) -> None:
    tally, skips = out.tally[tree.kind], out.skips[tree.kind]
    found = history.members(tree, leg.home)
    if isinstance(found, str):
        tally.other += 1
        skips.append((tree.label, found))
        return
    entry = leg.index.catalogue(tree.kind).get(tree.key)
    if entry is not None and entry.get("tree_hash") == history.tree_hash(found):
        tally.unchanged += 1
    else:
        why = _push_skip(leg, tree, found,
                         bases.get(tree.key, {}) if tree.kind == "projects" else {})
        if why is not None:
            tally.other += 1
            skips.append((tree.label, why))
            return
        plain, credentials = history.pack(found)
        out.credentials += [f"{tree.label}: {rel}" for rel in credentials]
        tally.moved += 1
        if not leg.apply:
            return
        meta = _meta(tree, found, *stamp, leg.home)
        put = archive.put_session if tree.kind == "sessions" else archive.put_project
        _ = put(leg.dest, leg.master, tree.key, plain, meta)
        leg.index.catalogue(tree.kind)[tree.key] = meta
        out.changed = True
    if tree.kind == "projects" and leg.apply:
        out.agreed[tree.key] = _digests(found)


def push(leg: Leg, found: Found, bases: Mapping[str, Digests], machine: str,
         now: str) -> Pushed:
    """Push every Tree this machine holds that the Index does not already record."""
    out = Pushed()
    for tree in found.trees:
        if tree.key:  # a project with no recorded cwd is reported as missing one
            _push_one(leg, tree, bases, out, (machine, now))
    return out


# --- pull --------------------------------------------------------------------


@dataclass
class Pulled:
    tally: dict[Kind, Tally] = field(default_factory=lambda: {k: Tally() for k in KINDS})
    diverged: dict[Kind, list[str]] = field(
        default_factory=lambda: {k: list[str]() for k in KINDS})
    replaced: list[str] = field(default_factory=list[str])
    owned: list[tuple[str, str]] = field(default_factory=list[tuple[str, str]])
    refused: list[tuple[str, str]] = field(default_factory=list[tuple[str, str]])
    unrestorable: list[tuple[str, str]] = field(default_factory=list[tuple[str, str]])
    unopenable: list[tuple[str, str]] = field(default_factory=list[tuple[str, str]])
    agreed: dict[str, Digests] = field(default_factory=dict[str, Digests])    # cwd -> Bases
    unchanged: dict[str, Digests] = field(default_factory=dict[str, Digests])  # replace whole
    filed: dict[str, Digests] = field(default_factory=dict[str, Digests])
    lines: list[str] = field(default_factory=list[str])  # --verbose detail


@dataclass(frozen=True)
class Pulling:
    """A pull's settings, beside its Leg."""
    found: Found  # this machine's History
    adapters: Mapping[str, Adapter]
    bases: Mapping[str, Digests]
    backups: Path
    maps: history.Maps = ()


def _local(found: Found, kind: Kind, key: str, root: Path, home: Path) -> Tree | None:
    """This machine's copy where the Archive's lands. A copy elsewhere - another project
    directory, or the one a --map moves away from - is not the one being written into."""
    return next((t for t in found.of(kind) if t.key == key and home / t.project_dir == root),
                None)


def _where(entry: Mapping[str, object], kind: Kind, key: str,
           pulling: Pulling) -> tuple[Chats, str] | str:
    """(where the agent keeps its Sessions, the recorded cwd), or why it cannot land here."""
    agent = entry.get("agent")
    agent = agent if isinstance(agent, str) else ""
    item = history.chats(agent, pulling.adapters)
    if agent not in pulling.adapters:
        return f"no adapter for agent {agent!r}"
    if item is None:
        return (f"agent {agent!r} carries no History on this machine (excluded in config?) - "
                "it stays in the Archive")
    cwd = entry.get("cwd") if kind == "sessions" else key
    if not isinstance(cwd, str) or not cwd:
        return "pushed without a cwd - no local project dir can be derived"
    return item, cwd


def _pull_one(leg: Leg, kind: Kind, key: str, pulling: Pulling, out: Pulled) -> None:
    entry = leg.index.catalogue(kind)[key]
    label = f"{key} ({entry.get('agent', '')})" if kind == "sessions" else key
    where = _where(entry, kind, key, pulling)
    if isinstance(where, str):
        out.unrestorable.append((label, where))
        return
    root = history.restore_root(*where, leg.home, pulling.maps)
    local = _local(pulling.found, kind, key, root, leg.home)
    if local is not None:
        here = history.members(local, leg.home)
        if isinstance(here, str):
            out.unrestorable.append((label, f"{here}; nothing was written"))
            return
        if history.tree_hash(here) == entry.get("tree_hash"):
            out.tally[kind].unchanged += 1
            if kind == "projects" and leg.apply:
                out.unchanged[key] = _digests(here)
            return
    elif not leg.apply:
        out.tally[kind].moved += 1
        out.lines.append(f"  new      {printable(label)}")
        return
    _land(leg, (kind, key, "replace" if local else "new"), root, pulling, out)


def _land(leg: Leg, ref: tuple[Kind, str, str], root: Path, pulling: Pulling,
          out: Pulled) -> None:
    kind, key, verb = ref
    entry = leg.index.catalogue(kind)[key]
    label = f"{key} ({entry.get('agent', '')})" if kind == "sessions" else key
    stored = _fetch(leg, kind, key, entry)
    if isinstance(stored, str):  # damaged, or not the version the Index records (ADR-0012)
        out.unrestorable.append((label, stored))
        out.unopenable.append((label, stored))
        return
    at = history.Landing(root, leg.home, pulling.backups, pulling.maps, leg.apply)
    landed = history.land(stored, pulling.bases.get(key, {}) if kind == "projects" else {}, at)
    tally = out.tally[kind]
    due = len(landed.written) + len(landed.owned) + len(landed.refused)
    if due:  # deferring to a link that holds a path is carryon working, not a no-op
        tally.moved += 1
        out.lines.append(f"  {verb:<8} {printable(label)} - {counted(due, 'file')}")
    elif landed.kept:
        tally.other += 1
    elif not landed.conflicted:
        tally.unchanged += 1
    out.lines += [f"  keep     ~/{printable(rel)} - this machine's copy is ahead"
                  for rel in landed.kept]
    out.replaced += landed.replaced
    out.owned += landed.owned
    out.refused += landed.refused
    into = history.conflict_dir(kind, key, root, leg.home)
    out.diverged[kind] += [history.rel_to_home(root / m, leg.home) for m in landed.conflicted]
    out.lines += [f"  conflict ~/{printable(history.rel_to_home(root / m, leg.home))} - the "
                  f"Archive's copy is under {printable(str(into))}" for m in landed.conflicted]
    aside = history.file_aside(stored, landed.conflicted, into, at)
    out.owned += aside.owned
    out.refused += aside.refused
    if leg.apply and kind == "projects":
        out.agreed[key] = landed.agreed
        out.filed[key] = aside.filed


def pull(leg: Leg, pulling: Pulling) -> Pulled:
    """Lay down every Index entry this machine does not already hold."""
    out = Pulled()
    for kind in KINDS:
        for key in sorted(leg.index.catalogue(kind)):
            _pull_one(leg, kind, key, pulling, out)
    return out


# --- the report --------------------------------------------------------------


def _part(kind: Kind, verb: str, tally: Tally, other: str) -> str:
    noun, plural = NOUNS[kind]
    extra = f", {tally.other} {other}" if tally.other else ""
    return f"{counted(tally.moved, noun, plural)} {verb} ({tally.unchanged} unchanged{extra})"


def _named(header: str, items: list[str], noun: str) -> list[str]:
    if not items:
        return []
    return [header.format(n=counted(len(items), noun)), *(f"    {item}" for item in items)]


def found_lines(found: Found, *, verbose: bool) -> list[str]:
    """What discovery could not carry, for push to say."""
    lines = _named("{n} not carried - they lead to carryon's own key or config:",
                   [f"~/{printable(rel)}" for rel in found.withheld], "History path")
    lines += _named("{n} couldn't be read, so nothing under them was carried:",
                    [f"~/{printable(rel)}: {printable(why)}" for rel, why in found.unreadable],
                    "History path")
    lines += _named("{n} can't be stored in an Archive, so they stay on this machine:",
                    [f"~/{printable(rel)}: {printable(why)}" for rel, why in found.unnamable],
                    "History path")
    if found.missing_cwd:
        count = len(found.missing_cwd)
        has, it = ("has", "it") if count == 1 else ("have", "they")
        lines.append(f"{counted(count, 'History path')} {has} no recorded working directory, "
                     f"so {it} can't be restored on another machine"
                     + (":" if verbose else f" (--verbose lists {'it' if count == 1 else 'them'})"))
        if verbose:
            lines += [f"  ~/{printable(rel)}" for rel in found.missing_cwd]
    return lines


def push_lines(out: Pushed, verb: str, *, verbose: bool) -> list[str]:
    lines = ["History: " + ", ".join(_part(k, verb, out.tally[k], "skipped") for k in KINDS)]
    if out.credentials:
        lines.append(f"  possible secrets in {counted(len(out.credentials), 'History file')}, "
                     "carried encrypted" + (":" if verbose else " (--verbose names them)"))
        if verbose:
            lines += [f"    {printable(label)}" for label in out.credentials]
    for kind in KINDS:
        noun, plural = NOUNS[kind]
        if out.skips[kind]:
            lines.append(f"Skipped {counted(len(out.skips[kind]), noun, plural)} rather than "
                         "overwrite the Archive's copy:")
            lines += [f"  {printable(label)}: {printable(why)}" for label, why in out.skips[kind]]
    return lines


def pull_lines(out: Pulled, found: Found, verb: str, backups: Path) -> list[str]:
    lines = ["History: " + ", ".join(_part(k, verb, out.tally[k], "ahead here") for k in KINDS)]
    lines += _named("  diverged: {n} inside Sessions - this machine's copy is kept and the "
                    "Archive's is under ~/.carryon/conflicts/:",
                    [f"~/{printable(rel)}" for rel in out.diverged["sessions"]], "file")
    lines += _named("  diverged: {n} - merge each from ~/.carryon/conflicts/, then run "
                    "`carryon resolve <path> --apply`:",
                    [f"~/{printable(rel)}" for rel in out.diverged["projects"]], "memory file")
    if out.replaced:
        lines.append(f"  {counted(len(out.replaced), 'memory file')} replaced by another "
                     "machine's edit; this machine's copies are backed up under "
                     f"{printable(str(backups))}")
    lines += _named("  not written: {n} - a link already holds each path (a History is never "
                    "written through one, --force included):",
                    [f"~/{printable(rel)} ({printable(owner)})" for rel, owner in out.owned],
                    "file")
    lines += _named("  not written: {n} - something else stands where each lands:",
                    [f"~/{printable(rel)}: {printable(why)}" for rel, why in out.refused], "file")
    lines += _named("  {n} couldn't be read, so the Archive's copies under them were compared "
                    "against nothing:",
                    [f"~/{printable(rel)}: {printable(why)}" for rel, why in found.unreadable],
                    "local path")
    return lines
