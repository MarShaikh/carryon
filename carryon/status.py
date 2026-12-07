"""status - what this machine and the Archive disagree about, said without
moving anything (ADR-0015, CONTEXT.md **Status**).

It reads the Index, the `setups/` listing and this machine, and nothing else:
no object is downloaded and nothing is written, here or at the Destination.
Its answers are therefore advisory, and that is safe only because it writes
nothing. The push or pull it suggests still makes every check of its own
before it writes. An Index can veto an overwrite and never authorise one, and
a status neither overwrites nor authorises.

The rules are the ones push and pull already ask, borrowed rather than
restated: the tree hash says whether a Session or a project differs at all,
`_behind_by_index` says when the Archive's main Transcript is longer or forked,
the Bases say which side of a project moved, and `stored_setup.choose` says
whose Setup a pull would lay down.
"""

import argparse
import hashlib
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from carryon import archive, discovery, fs, history, hook_record, resolve, setup
from carryon import state as states
from carryon.commands import common
from carryon.destinations import Destination
from carryon.entries import HistoryEntry
from carryon.model import Adapter
from carryon.stored_setup import catalogue, choose
from carryon.text import counted, printable

Direction = Literal["push", "pull"]
Item = tuple[Direction, str]  # (which way it would move, what it is)
PUSH: Direction = "push"
PULL: Direction = "pull"

_PUSHED_AT = re.compile(r"^(\d{4}-\d\d-\d\d)T(\d\d:\d\d)")


@dataclass(frozen=True)
class Survey:
    """What `status` found, before anything is printed. The session-end hook records the parts
    a session start reports (ADR-0019)."""

    dest: Destination
    note: str | None
    refused: tuple[archive.IndexRefusal, ...]
    items: list[Item]
    filed_memory: list[str]
    filed_sessions: list[str]
    setup_lines: list[str]
    setup_from: str | None  # the machine whose newer Setup a pull would bring

    @property
    def to_pull(self) -> int:
        return sum(1 for direction, _ in self.items if direction == PULL)


@dataclass(frozen=True)
class _Look:
    """What the History comparison reads: the Index, this machine, and its Adapters."""

    index: archive.Index
    found: discovery.Found
    effective: Mapping[str, Adapter]
    home: Path

    def pullable(self, entry: HistoryEntry) -> bool:
        """Whether this machine carries History for the entry's agent at all: what pull reports
        as unrestorable is not something to pull."""
        return history.chats(entry.agent, self.effective) is not None


def survey(home: Path) -> Survey:
    """Compare this machine with the Archive's Index. Reads only, prints nothing; refuses with
    SystemExit where status itself would."""
    home = Path(home)
    cfg, dest = common.open_destination(home)
    master = common.require_master(home)
    effective = common.effective_adapters(cfg, home)
    index = archive.load_index(dest, master)
    # The notes push and pull print, and nothing more: a status refuses nothing, and the
    # High-water mark stays where it was.
    seen = states.load(home, cfg.destination)
    look = _Look(index, discovery.discover(home, list(effective.values())), effective, home)
    memory = resolve.filed_memory(look.found, home)
    sessions = _filed_sessions(look)
    # What is filed is reported as filed and not also as something to pull: the pull would
    # only file it again, and nothing about a filed copy is closed by `sync` (ADR-0015).
    items = (_sessions(look, filed=set(sessions))
             + _projects(look, seen.bases, filed={f.tree.key for f in memory}))
    setup_lines, setup_from = _setup(dest, index, home, effective, seen.setup_mark)
    return Survey(dest, states.removal_note(seen, index) or states.rollback_note(seen, index),
                  index.refused, items, sorted(_home_path(f.path, home) for f in memory),
                  sessions, setup_lines, setup_from)


def run(args: argparse.Namespace, home: Path) -> int:
    home, verbose = Path(home), common.flag(args, "verbose")
    found = survey(home)
    for line in _warnings(found, home):
        print(line)
    if not (found.items or found.filed_memory or found.filed_sessions or found.setup_lines):
        print(f"in step with {found.dest.describe()}")
        return 0
    print("\n".join([f"status: {found.dest.describe()}",
                     *_history_lines(found.items, verbose=verbose),
                     *_filed_lines(found, verbose=verbose), *found.setup_lines]))
    return 0


def _warnings(found: Survey, home: Path) -> list[str]:
    lines = [f"warning: {found.note}", ""] if found.note else []
    if found.refused:
        lines += [(f"{counted(len(found.refused), 'entry', 'entries')} in the Archive's Index "
                   "couldn't be read - left out below:"),
                  *(f"  {printable(str(r.key))}: {printable(r.why)}" for r in found.refused),
                  ""]
    failed = hook_record.last_failure(home)
    return lines + ([failed, ""] if failed else [])


def _history_lines(items: list[Item], *, verbose: bool) -> list[str]:
    if not items:
        return []
    to_push = sum(1 for direction, _ in items if direction == PUSH)
    parts = [f"{n} to {way}" for n, way in ((to_push, PUSH), (len(items) - to_push, PULL)) if n]
    lines = [f"History: {', '.join(parts)} - run `carryon sync --apply`"]
    return lines + ([f"  {way:<8} {label}" for way, label in sorted(items)] if verbose else [])


def _filed_lines(found: Survey, *, verbose: bool) -> list[str]:
    lines: list[str] = []
    memory, sessions = found.filed_memory, found.filed_sessions
    if memory:
        lines.append(f"Filed: {counted(len(memory), 'memory file')} diverged - merge "
                     f"{'it' if len(memory) == 1 else 'each'}, then run `carryon resolve`")
        lines += [f"  filed    {printable(path)}" for path in memory] if verbose else []
    if sessions:
        lines.append(f"Filed: {counted(len(sessions), 'Session')} diverged - the Archive's copy "
                     "is under ~/.carryon/conflicts/<uuid>/ for you to merge")
        lines += ([f"  filed    ~/.carryon/conflicts/{printable(uuid)}/" for uuid in sessions]
                  if verbose else [])
    return lines


# --- the History -------------------------------------------------------------------------------


def _sessions(look: _Look, *, filed: set[str]) -> list[Item]:
    entries, skip = look.index.sessions, _refused(look.index, "sessions")
    local: dict[str, list[discovery.Tree]] = {}
    for session in look.found.of("sessions"):
        local.setdefault(session.key, []).append(session)
    items: list[Item] = []
    for uuid, copies in sorted(local.items()):
        entry = None if uuid in skip else entries.get(uuid)
        direction = (None if uuid in skip else PUSH if entry is None
                     else _session_direction(copies, entry, look.home))
        if direction is not None and not (direction == PULL and uuid in filed):
            items.append((direction, f"{printable(uuid)} ({printable(copies[0].agent)})"))
    return items + [(PULL, f"{printable(uuid)} ({printable(entry.agent)})")
                    for uuid, entry in sorted(entries.items())
                    if uuid not in local and entry.cwd and look.pullable(entry)]


def _refused(index: archive.Index, name: str) -> set[str]:
    """Per catalogue, as push keeps them: a cwd and a UUID are different namespaces, and a
    refusal in one must not hide a key in the other."""
    return {r.key for r in index.refused if r.catalogue == name}


def _session_direction(copies: list[discovery.Tree], entry: HistoryEntry,
                       home: Path) -> Direction | None:
    """PUSH, PULL, or None when this machine already holds what the Index describes. Only the
    Index and the local bytes are read: a main Transcript shorter than the stored one, or one
    whose prefix differs, is behind or forked, and anything else that differs is for push to
    compare."""
    readable = [(session, members) for session in copies
                if not isinstance(members := history.members(session, home), str)]
    if not readable or any(history.tree_hash(m) == entry.tree_hash for _, m in readable):
        return None  # in step, or nothing here would read: push and pull say why
    session, members = readable[0]
    return PULL if _behind_by_index(entry, members.get(session.main, b"")) else PUSH


def _behind_by_index(entry: HistoryEntry, canon: bytes) -> bool:
    """Whether the Index alone shows this machine's main Transcript behind or forked: shorter
    than the stored one, or not its prefix. Status reads no object, so this is the one question
    it can answer without one."""
    main = entry.main
    if main is None or not main.sha256 or main.size is None:
        return False
    return (len(canon) < main.size
            or hashlib.sha256(canon[:main.size]).hexdigest() != main.sha256)


def _projects(look: _Look, bases: states.Digests, *, filed: set[str]) -> list[Item]:
    entries, skip = look.index.projects, _refused(look.index, "projects")
    local = {tree.key: tree for tree in look.found.of("projects") if tree.key}
    items: list[Item] = []
    for cwd, tree in sorted(local.items()):
        direction = None if cwd in skip else _project_direction(look, tree, bases.get(cwd))
        if direction is not None and not (direction == PULL and cwd in filed):
            items.append((direction, f"memory {printable(cwd)} ({printable(tree.agent)})"))
    return items + [(PULL, f"memory {printable(cwd)} ({printable(entry.agent)})")
                    for cwd, entry in sorted(entries.items())
                    if cwd not in local and look.pullable(entry)]


def _project_direction(look: _Look, tree: discovery.Tree,
                       base: Mapping[str, str] | None) -> Direction | None:
    """The Base says which side moved. With none, pull's prefix rule decides."""
    members = history.members(tree, look.home)
    entry = look.index.projects.get(tree.key)
    if isinstance(members, str):
        return None
    if entry is None:
        return PUSH if members else None
    here, there = history.tree_hash(members), entry.tree_hash
    agreed = history.digests_hash(base) if base else None
    only_here_moved = agreed is not None and here != agreed and there == agreed
    return None if here == there else PUSH if only_here_moved else PULL


def _home_path(path: Path, home: Path) -> str:
    try:
        return "~/" + path.relative_to(home).as_posix()
    except ValueError:
        return str(path)


def _filed_sessions(look: _Look) -> list[str]:
    """A Session is filed under ~/.carryon/conflicts/<uuid>/, and only a directory named for a
    Session this machine or the Index knows is counted as one."""
    known = {s.key for s in look.found.of("sessions")} | set(look.index.sessions)
    root = fs.state_dir(look.home) / "conflicts"
    return [uuid for uuid in sorted(known) if _holds_a_file(root / uuid)]


def _holds_a_file(directory: Path) -> bool:
    try:
        return directory.is_dir() and any(p.is_file() for p in directory.rglob("*"))
    except OSError:
        return False


# --- the Setup ---------------------------------------------------------------------------------


def _setup(dest: Destination, index: archive.Index, home: Path,
           effective: Mapping[str, Adapter],
           mark: states.SetupMark | None) -> tuple[list[str], str | None]:
    """(lines, the machine whose newer Setup a pull would bring, or None)."""
    here = setup.digest_here(home, effective)
    if mark is None:
        return [("Setup: a push would refuse it - `carryon push` shows why" if here is None
                 else "Setup: not known here until a full push or pull")], None
    # A pull does not capture this machine, so a refusal here does not stop one, and another
    # machine's newer Setup is still worth saying.
    lines = ["Setup: a push would refuse it - `carryon push` shows why"] if here is None else []
    changed_here = here is not None and here != mark.digest
    setups, _ = catalogue(dest, index)
    source, _ = choose(setups)
    entry = setups.get(source) if source is not None else None
    newer = source if entry is not None and entry.stamp != mark.stamp else None
    if entry is not None and newer is not None:
        lines.append(f"Setup: {printable(newer)} pushed changes ({_when(entry.pushed_at)}) - run "
                     "`carryon pull --apply` to bring them here"
                     + ("; it replaces the changes made here, after backing them up"
                        if changed_here else ""))
    if changed_here:
        lines.append("Setup: changed here since your last push - run `carryon push --apply` to "
                     "send it")
    return lines, newer


def _when(pushed_at: str) -> str:
    match = _PUSHED_AT.match(pushed_at)
    return printable(pushed_at) if match is None else f"{match.group(1)} {match.group(2)}"
