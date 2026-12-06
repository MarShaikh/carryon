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
_TABLES = ("destinations", "setup_marks", "bases", "filed_bases")


@dataclass(frozen=True)
class SetupMark:
    stamp: str   # the stamp of the Setup push or pull this machine last matched
    digest: str  # this machine's Setup then; "" when it is not known to match


@dataclass
class State:
    path: Path
    spec: str
    revision: int = 0
    setup_mark: SetupMark | None = None
    bases: Digests = field(default_factory=dict[str, dict[str, str]])
    filed: Digests = field(default_factory=dict[str, dict[str, str]])
    unusable: str | None = None  # why the file would not read; it is then never written
    raw: dict[str, object] = field(default_factory=dict[str, object])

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
        raw=raw)


def _dumped(state: State) -> dict[str, object]:
    out = dict(state.raw)
    mine: dict[str, object] = {
        "destinations": {"index_revision": state.revision} if state.revision else None,
        "setup_marks": (None if state.setup_mark is None else
                        {"stamp": state.setup_mark.stamp, "digest": state.setup_mark.digest}),
        "bases": state.bases or None,
        "filed_bases": state.filed or None,
    }
    for table in _TABLES:
        rows = out.get(table)
        rows = dict(rows) if is_object(rows) else {}
        value = mine[table]
        if value is None:
            _ = rows.pop(state.spec, None)
        else:
            rows[state.spec] = value
        if rows:
            out[table] = rows
        else:
            _ = out.pop(table, None)
    return out


def save(state: State) -> bool:
    """Write the State if it changed. False, having said why, when it could not be written."""
    if state.unusable is not None:
        return False
    out = _dumped(state)
    if out == state.raw:
        return True
    try:
        why = fs.write_state_bytes(
            state.path, (json.dumps(out, indent=2, sort_keys=True) + "\n").encode())
    except OSError as exc:
        why = fs.why_failed(exc)
    if why is not None:
        print(f"warning: could not record what this machine has seen at {state.path} "
              f"({why}). Until it can, carryon can't tell a rolled-back Index, "
              "edited memory files travel only when they add to the end of the other copy, and "
              "`carryon status` can't say whether this Setup is current.")
        return False
    state.raw = out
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
