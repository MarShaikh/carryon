"""The typed entries of the Index's three catalogues, and the one reader of each.

The JSON is the one every carryon has written (0.2.x included), so an Index sealed by an older
carryon still reads; a field this carryon does not read is kept and sealed back unchanged.
"""

from dataclasses import dataclass
from typing import Final, Literal, TypeAlias

from carryon.model import is_object

Catalogue: TypeAlias = Literal["sessions", "projects", "setups"]
_PROJECT_FIELDS: Final = ("object", "agent", "tree_hash", "machine", "pushed_at")
_SESSION_FIELDS: Final = (*_PROJECT_FIELDS, "cwd", "main_path", "main_sha256", "main_size")
_SETUP_FIELDS: Final = ("pushed_at", "stamp")


@dataclass(frozen=True)
class Main:
    """A Session's main Transcript, which is what its object is checked by."""

    path: str
    sha256: str
    size: int | None  # None: not recorded


@dataclass(frozen=True, kw_only=True)
class HistoryEntry:
    """A Session's or a project's record: the object holding it, and what that must hash to."""

    obj: str  # the Archive key of the sealed object; "object" in the Index
    agent: str
    tree_hash: str
    machine: str = ""
    pushed_at: str = ""
    cwd: str | None = None  # a Session's working directory, '~'-canonical
    main: Main | None = None  # a Session's; None for a project
    extra: tuple[tuple[str, object], ...] = ()  # fields this carryon does not read, kept


@dataclass(frozen=True)
class SetupEntry:
    """A machine's Setup push: its SETUP.stamp must say the same `stamp`."""

    pushed_at: str
    stamp: str  # never empty: an empty one would match an empty SETUP.stamp
    extra: tuple[tuple[str, object], ...] = ()  # fields this carryon does not read, kept


def _text(entry: dict[str, object], name: str, *, optional: bool = False) -> str | None:
    value = entry.get(name)
    if (value is None and optional) or isinstance(value, str):
        return value
    if value is None:
        raise ValueError(f"it records no '{name}', which carryon writes in every entry")
    raise ValueError(f"it records '{name}' as a {type(value).__name__} where carryon writes a "
                     "string")


def _shown(entry: dict[str, object], name: str) -> str:
    """A field carryon only prints: one it cannot print reads as unrecorded."""
    value = entry.get(name)
    return value if isinstance(value, str) else ""


def _extra(entry: dict[str, object], known: tuple[str, ...]) -> tuple[tuple[str, object], ...]:
    return tuple((k, v) for k, v in entry.items() if k not in known)


def _main(entry: dict[str, object]) -> Main:
    size = entry.get("main_size")
    if size is not None and (not isinstance(size, int) or isinstance(size, bool) or size < 0):
        raise ValueError(f"it records 'main_size' as {size!r} where carryon writes a length")
    return Main(_text(entry, "main_path", optional=True) or "",
                _text(entry, "main_sha256", optional=True) or "", size)


def history_entry(catalogue: Catalogue, entry: dict[str, object]) -> HistoryEntry:
    """The typed entry, or ValueError naming the field carryon did not write."""
    session = catalogue == "sessions"
    return HistoryEntry(
        obj=_text(entry, "object") or "", agent=_text(entry, "agent") or "",
        tree_hash=_text(entry, "tree_hash") or "",
        machine=_shown(entry, "machine"), pushed_at=_shown(entry, "pushed_at"),
        cwd=_text(entry, "cwd", optional=True) if session else None,
        main=_main(entry) if session else None,
        extra=_extra(entry, _SESSION_FIELDS if session else _PROJECT_FIELDS))


def entry_json(entry: HistoryEntry | SetupEntry) -> dict[str, object]:
    extra: dict[str, object] = dict(entry.extra)
    if isinstance(entry, SetupEntry):
        return {**extra, "pushed_at": entry.pushed_at, "stamp": entry.stamp}
    out: dict[str, object] = {**extra, "object": entry.obj, "agent": entry.agent,
                              "tree_hash": entry.tree_hash, "machine": entry.machine,
                              "pushed_at": entry.pushed_at}
    if entry.main is not None:
        out.update(cwd=entry.cwd, main_path=entry.main.path, main_sha256=entry.main.sha256)
        if entry.main.size is not None:
            out["main_size"] = entry.main.size
    return out


def typed_entry(catalogue: Catalogue, bad_key: str | None,
                entry: object) -> HistoryEntry | SetupEntry | str:
    """The entry carryon will use, or why not. `bad_key` is why its key names nothing, or None."""
    try:
        return _typed_or_raise(catalogue, bad_key, entry)
    except ValueError as exc:
        return str(exc)


def _typed_or_raise(catalogue: Catalogue, why: str | None,
                    entry: object) -> HistoryEntry | SetupEntry:
    if why is not None:
        raise ValueError(f"its key in the '{catalogue}' catalogue is {why}. A catalogue key is "
                         "what the object it stands for is sealed and named under")
    if not is_object(entry):
        raise ValueError(f"the '{catalogue}' catalogue holds a {type(entry).__name__} under that "
                         "name where carryon writes an object")
    if catalogue == "setups":
        if not (stamp := _text(entry, "stamp")):
            raise ValueError("it records an empty 'stamp', which would vouch for any Setup "
                             "that has none")
        return SetupEntry(_shown(entry, "pushed_at"), stamp, _extra(entry, _SETUP_FIELDS))
    return history_entry(catalogue, entry)
