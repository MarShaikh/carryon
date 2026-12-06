"""What this machine has seen of each Archive: ~/.carryon/state.json, one typed `State` per spec.

The file is keyed by Destination spec, and four tables hold one entry per spec:

    destinations[spec].index_revision   the High-water mark: the newest Index revision seen
    setup_marks[spec]                   the Setup mark: {stamp, digest} (CONTEXT.md)
    bases[spec][cwd][member]            the Base of each project memory file (ADR-0015)
    filed_bases[spec][cwd][member]      the Archive copy each filed conflict holds

A command loads its spec's `State` once and saves it once. A file that will not read is named
once, read as nothing seen, and never written over: the user is the one who can repair it.
Everything else in the file - other specs, keys a later carryon adds - is kept as it was.
"""

import json
from collections.abc import Generator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path

from carryon import archive, fs
from carryon.model import is_object

Digests = dict[str, dict[str, str]]  # cwd -> member -> sha256 of its canonical bytes


@dataclass(frozen=True)
class SetupMark:
    stamp: str   # the stamp of the Setup push or pull this machine last matched
    digest: str  # this machine's Setup then; "" when it is not known to match


@dataclass(frozen=True)
class _Seen:
    """The typed fields as the file last held them: what `save` compares against."""
    revision: int
    setup_mark: SetupMark | None
    bases: Digests
    filed: Digests


def _copied(digests: Digests) -> Digests:
    return {cwd: dict(members) for cwd, members in digests.items()}


@dataclass
class State:
    path: Path
    spec: str
    revision: int = 0
    setup_mark: SetupMark | None = None
    bases: Digests = field(default_factory=dict[str, dict[str, str]])
    filed: Digests = field(default_factory=dict[str, dict[str, str]])
    unusable: str | None = None  # why the file would not read; it is then never written
    failed: bool = False         # a write failed and said so; it is not said again
    seen: _Seen = field(init=False)

    def __post_init__(self) -> None:
        self.settle()

    def settle(self) -> None:
        """Take the fields as what the file holds."""
        self.seen = _Seen(self.revision, self.setup_mark, _copied(self.bases),
                          _copied(self.filed))

    def see(self, revision: int) -> None:
        """Raise the High-water mark; it never goes down."""
        self.revision = max(self.revision, revision)


def path(home: str | Path) -> Path:
    return fs.state_dir(home) / "state.json"


def _entry(raw: dict[str, object], table: str, spec: str) -> dict[str, object]:
    rows = raw.get(table)
    entry = rows.get(spec) if is_object(rows) else None
    return entry if is_object(entry) else {}


def _digests(entry: dict[str, object]) -> Digests:
    return {cwd: {m: h for m, h in members.items() if isinstance(h, str)}
            for cwd, members in entry.items() if is_object(members)}


def _revision(value: object) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else 0


def load(home: str | Path, spec: str) -> State:
    where = path(home)
    raw = fs.read_state_json(where)
    if isinstance(raw, fs.Refused):
        print(f"warning: carryon would not read {where} - {raw.why}. It records there what this "
              "machine has seen of each Archive, so until the file is repaired or removed carryon "
              "can't tell a rolled-back or deleted Index, and an edited memory file only travels "
              "if it adds to the end of the other copy. carryon will not write over it.")
        return State(where, spec, unusable=raw.why)
    raw = raw or {}
    mark = _entry(raw, "setup_marks", spec)
    stamp, digest = mark.get("stamp"), mark.get("digest")
    return State(
        where, spec,
        revision=_revision(_entry(raw, "destinations", spec).get("index_revision")),
        setup_mark=(SetupMark(stamp, digest)
                    if isinstance(stamp, str) and isinstance(digest, str) else None),
        bases=_digests(_entry(raw, "bases", spec)),
        filed=_digests(_entry(raw, "filed_bases", spec)),
    )


def _spec_entry(out: dict[str, object], table: str, spec: str) -> dict[str, object] | None:
    """This spec's row in `table`, made if missing; None when what stands there is not one."""
    rows = out.setdefault(table, {})
    if not is_object(rows):
        return None
    entry = rows.setdefault(spec, {})
    return entry if is_object(entry) else None


def _put_revision(out: dict[str, object], state: State) -> bool:
    entry = _spec_entry(out, "destinations", state.spec)
    if entry is not None:  # another command may have seen further since: keep the higher one
        entry["index_revision"] = max(_revision(entry.get("index_revision")), state.revision)
    return entry is not None


def _put_mark(out: dict[str, object], state: State) -> bool:
    mark = state.setup_mark
    if mark is None:
        marks = out.get("setup_marks")
        if is_object(marks):
            _ = marks.pop(state.spec, None)
        return True
    entry = _spec_entry(out, "setup_marks", state.spec)
    if entry is not None:
        entry.update(stamp=mark.stamp, digest=mark.digest)
    return entry is not None


def _put_digests(out: dict[str, object], table: str, spec: str, now: Digests,
                 then: Digests) -> bool:
    """Only the cwds that changed, so a cwd another command recorded meanwhile stays."""
    entry = _spec_entry(out, table, spec)
    if entry is None:
        return False
    for cwd in now.keys() | then.keys():
        if now.get(cwd) == then.get(cwd):
            continue
        if cwd in now:
            entry[cwd] = dict(now[cwd])
        else:
            _ = entry.pop(cwd, None)
    return True


def _put_bases(out: dict[str, object], state: State) -> bool:
    return _put_digests(out, "bases", state.spec, state.bases, state.seen.bases)


def _put_filed(out: dict[str, object], state: State) -> bool:
    return _put_digests(out, "filed_bases", state.spec, state.filed, state.seen.filed)


def _merged(out: dict[str, object], state: State) -> str | None:
    """Put what changed since `state.seen` into `out`, the file as it is now; else the table
    that is not an object and so cannot take it."""
    was = state.seen
    for table, changed, put in (
            ("destinations", state.revision != was.revision, _put_revision),
            ("setup_marks", state.setup_mark != was.setup_mark, _put_mark),
            ("bases", state.bases != was.bases, _put_bases),
            ("filed_bases", state.filed != was.filed, _put_filed)):
        if changed and not put(out, state):
            return table
    return None


def _failed(state: State, why: str) -> bool:
    if not state.failed:
        state.failed = True
        print(f"warning: could not record what this machine has seen at {state.path} ({why}). "
              "Until it can, carryon can't tell a rolled-back Index, edited memory files travel "
              "only when they add to the end of the other copy, and `carryon status` can't say "
              "whether this Setup is current.")
    return False


def _written(state: State) -> str | None:
    """Merge onto the file as it is now - another command may have written since load - and
    write it; None, or why not."""
    fresh = fs.read_state_json(state.path)
    if isinstance(fresh, fs.Refused):
        return f"it no longer reads: {fresh.why}"
    out = fresh or {}
    broken = _merged(out, state)
    if broken is not None:
        return (f"its {broken!r} entry is not a JSON object, and carryon does not replace what "
                "it cannot read")
    try:
        return fs.write_state_bytes(
            state.path, (json.dumps(out, indent=2, sort_keys=True) + "\n").encode())
    except OSError as exc:
        return fs.why_failed(exc)


def save(state: State) -> bool:
    """Write what changed since load. False, having said why once, when it could not be."""
    if state.unusable is not None:
        return False
    was = state.seen
    if (state.revision, state.setup_mark, state.bases, state.filed) == (
            was.revision, was.setup_mark, was.bases, was.filed):
        return True  # nothing changed: the file is not touched
    why = _written(state)
    if why is not None:
        return _failed(state, why)
    state.settle()
    return True


@contextmanager
def held(home: str | Path, spec: str, *, keep: bool = True) -> Generator[State, None, None]:
    """The spec's State for one command, saved when it ends - however it ends - if `keep`."""
    state = load(home, spec)
    try:
        yield state
    finally:
        if keep:
            _ = save(state)


# --- what the High-water mark says about an Index ----------------------------


def rollback_note(state: State, index: archive.Index) -> str | None:
    if not state.revision or index.revision >= state.revision:
        return None
    return (f"the Archive's Index is at revision {index.revision}, but this machine has already "
            f"seen revision {state.revision}, so it has been rolled back. Anything pushed after "
            f"revision {index.revision} is missing from it.")


def removal_note(state: State, index: archive.Index) -> str | None:
    if not index.absent or not state.revision:
        return None
    return (f"the Archive has no Index at {archive.INDEX_KEY}, but this machine read one there "
            f"at revision {state.revision}, so it has been deleted at the Destination.")


def refuse_removed(state: State, index: archive.Index, verb: str) -> None:
    note = removal_note(state, index)
    if note is not None:
        raise SystemExit(
            f"refusing to {verb}: {note}\nRestore an earlier copy of the Archive (a git "
            "Destination keeps one in its history). If it was emptied on purpose, remove this "
            f"Destination's entry from {state.path} and push again.")


def refuse_rolled_back(state: State, index: archive.Index) -> None:
    note = rollback_note(state, index)
    if note is not None:
        raise SystemExit(
            f"refusing to push: {note}\nRestore the newer Index, or, if the rollback was "
            f"deliberate, remove this Destination's entry from {state.path}.")


def warn_rolled_back(state: State, index: archive.Index) -> None:
    note = rollback_note(state, index)
    if note is not None:
        print(f"warning: {note}\n")
