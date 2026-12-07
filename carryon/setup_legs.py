"""The Setup half of push and pull, and `carryon capture`.

A push seals what `setup.collect` read, with this home spelled '~' (ADR-0006) and a fresh stamp
the Index records beside it (ADR-0014). A pull restores the Setup the Index vouches for, item by
item, backing up what it replaces (ADR-0002), and only into paths an Adapter here declares.
"""

from collections.abc import Collection, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from carryon import archive, capture, config, fs, rekey, restore, setup, stored_setup
from carryon import manifest as mf
from carryon.entries import SetupEntry
from carryon.history import rel_to_home
from carryon.history_legs import Leg
from carryon.state import SetupMark
from carryon.text import counted, printable

SETUP_NOT_CHOSEN: Final = "Setup: skipped - no Setup category was chosen"
SETUP_NOT_SYNCED: Final = "Setup: not synced - `carryon push` and `pull` carry it"
_WHOLE: Final = (" Push the whole Setup (`carryon push --apply` with no --category or --agent) "
                 "to replace it.")


def skipped(choice: setup.Choice) -> list[str]:
    return [SETUP_NOT_SYNCED if choice.in_sync else SETUP_NOT_CHOSEN]


# --- push --------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Pushed:
    lines: list[str]
    code: int = 0
    pushed: bool = False
    digest: str | None = None  # this machine's whole Setup as pushed, for the Setup mark


@dataclass(frozen=True)
class Sealed:
    """A Setup as a push seals it: this home spelled '~' (ADR-0006), binary files left out."""

    files: dict[str, bytes]
    manifest: mf.Manifest
    binary: list[str]  # Setup paths a sealed Setup leaves out: it carries text only
    withheld: int  # Manifest paths naming a folder on this machine


def _sealable(c: setup.Collected, home: Path) -> Sealed:
    files: dict[str, bytes] = {}
    binary: list[str] = []
    for rel, data in c.files.items():
        try:
            files[rel] = rekey.canon_path(data.decode(), home).encode()
        except UnicodeDecodeError:
            binary.append(rel)
    manifest, withheld = mf.neutral(c.manifest, home)
    files.update({"MANIFEST.json": mf.dumps(manifest),
                  "RESTORE.md": restore.build_restore(manifest).encode()})
    return Sealed(files, manifest, binary, withheld)


def _refuse_partial(why: str) -> SystemExit:
    return SystemExit(f"refusing a partial Setup push: {why}.{_WHOLE}")


def _overlay(leg: Leg, machine: str, sealed: Sealed,
             pushed: Collection[str]) -> tuple[dict[str, bytes], list[str]]:
    """A partial push merged onto the stored Setup, so what it did not select survives."""
    entry = leg.index.setups.get(machine)
    try:
        stored = archive.get_setup(leg.dest, leg.master, machine)
    except archive.SetupMissing as exc:
        if entry is not None:
            raise _refuse_partial(
                f"the encrypted Index records a Setup for '{printable(machine)}' and the Archive "
                "holds no object for it, so a partial push has nothing to merge onto and would "
                "drop every item it did not select") from exc
        prefix = printable(archive.setup_prefix(machine))
        return sealed.files, [f"  note     {prefix} - nothing to overlay onto ({exc})"]
    except archive.ObjectRefused as exc:
        raise _refuse_partial(f"the stored Setup could not be read to merge onto ({exc}). "
                              "Carrying on would drop every item this push did not select"
                              ) from exc
    stamped = archive.read_stamp(stored.get(archive.SETUP_STAMP_NAME))
    if stamped is None or stored_setup.stale(stamped["stamp"], entry):
        raise _refuse_partial(
            f"the Archive's stored Setup for '{printable(machine)}' is not the one the "
            "encrypted Index records as current. A partial push merges that tree into the one "
            "it seals, so carrying on would put this machine's key behind an earlier Setup "
            "served back in its place")
    old = mf.read(stored)
    if isinstance(old, str):
        raise _refuse_partial(
            f"{old} - in the Archive's stored Setup ({printable(archive.setup_key(machine))}). "
            "A partial push merges onto it, so carrying on would drop every item this push did "
            "not select")
    merged = mf.merged(old, sealed.manifest, pushed)
    kept = {rel: data for rel, data in stored.items()
            if rel not in sealed.binary and _survives(rel, old, sealed.manifest, pushed)}
    return {**kept, **sealed.files, "MANIFEST.json": mf.dumps(merged),
            "RESTORE.md": restore.build_restore(merged).encode()}, []


def _survives(rel: str, old: mf.Manifest, fresh: mf.Manifest, pushed: Collection[str]) -> bool:
    """Whether a stored file outlives a partial push: no record this push replaces holds it,
    or a record it keeps does. A file the push no longer finds here is not carried forward."""
    def holds(r: mf.Record) -> bool:
        return rel == r.dst or rel.startswith(r.dst.rstrip("/") + "/")
    replaced = [key in fresh.agents and r.category in pushed
                for key, agent in old.agents.items() for r in agent.items if holds(r)]
    return not all(replaced) or not replaced


def _home_path(rel: str, manifest: mf.Manifest) -> str:
    """Where a file inside the Setup came from under $HOME, for the report."""
    for item in (i for agent in manifest.agents.values() for i in agent.items):
        if rel == item.dst or rel.startswith(item.dst.rstrip("/") + "/"):
            return item.src.rstrip("/") + rel[len(item.dst.rstrip("/")):]
    return rel


def push(leg: Leg, choice: setup.Choice, machine: str, stamp: tuple[str, str]) -> Pushed:
    """Seal this machine's Setup, whole or merged onto the stored one. `stamp` is (now, stamp)."""
    if not choice.categories:
        return Pushed(skipped(choice))
    c = setup.collect(leg.home, choice.adapters, choice.categories, choice.agents)
    if not isinstance(c, setup.Collected):
        return Pushed(setup.refusal_lines(c, "pushed"), 2 if leg.apply else 1)
    sealed = _sealable(c, leg.home)
    files, notes = sealed.files, list[str]()
    if leg.apply and not choice.whole:
        files, notes = _overlay(leg, machine, sealed, choice.categories)
    if leg.apply:
        files[archive.SETUP_STAMP_NAME] = archive.stamp_bytes(*stamp)
        archive.put_setup(leg.dest, leg.master, machine, files)
    verb = "pushed" if leg.apply else "to push"
    lines = notes + capture.summary(f"{verb}, encrypted", c, "carried encrypted",
                                    verbose=choice.verbose, extra=_binary_lines(sealed))
    if choice.verbose and sealed.withheld:
        lines.append(f"  {counted(sealed.withheld, 'manifest path')} left out - they name a "
                     "folder on this machine")
    return Pushed(lines, pushed=leg.apply, digest=setup.digest(c) if choice.whole else None)


def _binary_lines(sealed: Sealed) -> list[str]:
    named = [_home_path(rel, sealed.manifest) for rel in sealed.binary]
    if len(named) == 1:
        return [(f"  not carried: 1 binary file ({printable(named[0])}) - a Setup carries text "
                "files only")]
    return ([f"  not carried: {len(named)} binary files - a Setup carries text files only:",
             *(f"    {printable(rel)}" for rel in named)] if named else [])


def _restored(target: Path, data: bytes, home: Path, pulling: "Pulling",
              identities: config.StateIdentities) -> str | None:
    """Write one stored file at `target`, the one there first backed up; or why not."""
    try:
        if target.is_file():
            here, why = config.read_carryable(target, home, identities, leaves_machine=False)
            saved = (f"the file that is there now will not read ({why})" if here is None
                     else _backed_up(pulling.backups / rel_to_home(target, home), here, home))
            if saved is not None:
                return (f"{saved}. Nothing was replaced, since the file here could not be backed "
                        "up first")
    except OSError as exc:
        return (f"this machine would not take that write ({fs.why_failed(exc)}) - the stored "
                "Setup names a path that is something else here")
    data = rekey.expanded_text(data, home, pulling.maps)
    why = fs.write_owned(target, data, home, policy="force" if pulling.force else "owned")
    return None if why is None else (f"{why} - the stored Setup names a path that is "
                                      "something else here")


def _backed_up(backup: Path, data: bytes, home: Path) -> str | None:
    """Save the file a pull replaces, in a name never used before (ADR-0002)."""
    parts = backup.relative_to(fs.state_dir(home)).parts
    room = fs.state_write_path(home, *parts)
    if isinstance(room, fs.Refused):
        return room.why
    return fs.write_state_bytes(backup, data, policy="new")


# --- pull ----------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Pulling:
    """A pull's settings for its Setup half, beside its Leg."""

    choice: setup.Choice
    rolled_back: str | None  # the state file to edit, when the Index was rolled back
    maps: tuple[tuple[str, str], ...] = ()
    force: bool = False
    backups: Path = Path()


@dataclass(frozen=True)
class Pulled:
    lines: list[str]
    denied: bool = False  # the Setup carryon chose did not land; the exit code says so
    restored: bool = False  # a Setup was laid down, so `mark` is this machine's mark now
    mark: SetupMark | None = None


def pull(leg: Leg, pulling: Pulling) -> Pulled:
    """Restore the Setup the Index vouches for, or say why none was."""
    if not pulling.choice.categories:
        return Pulled([] if pulling.choice.in_sync else [SETUP_NOT_CHOSEN])
    try:
        setups, unusable = stored_setup.catalogue(leg.dest, leg.index)
    except SystemExit as exc:
        return Pulled([("Setup: not restored - the Destination failed while it was being read: "
                       f"{printable(str(exc))}. Pull again once it is reachable.")], denied=True)
    notes = [f"  refused: a stored Setup named '{printable(name)}': {printable(why)}"
             for name, why in unusable]
    picked = _pick(leg, pulling, setups, notes)
    return picked if isinstance(picked, Pulled) else _restore(leg, pulling, *picked, notes)


def _pick(leg: Leg, pulling: Pulling, setups: dict[str, SetupEntry | None],
          notes: list[str]) -> Pulled | tuple[str, SetupEntry]:
    """(the machine whose Setup to restore, its Index entry), or why there is none."""
    if pulling.rolled_back is not None:
        return Pulled([("Setup: not restored - the Archive's Index has been rolled back. Restore "
                       "the newer Index, or, if the rollback was deliberate, remove this "
                       f"Destination's entry from {pulling.rolled_back}."), *notes],
                      denied=bool(setups))
    if not setups:
        names = ", ".join(printable(m) for m in sorted(leg.index.setups))
        line = ("Setup: nothing under setups/ that carryon can use" if notes else
                f"Setup: not restored - the Index records Setup pushes for {names}, but the "
                "Archive holds none of them. Push the Setup again from a machine with the "
                "master key." if names else "Setup: none in the Archive")
        return Pulled([line, *notes], denied=bool(notes or names))
    source, ignored = stored_setup.choose(setups)
    entry = setups.get(source or "")
    if source is None or entry is None:
        return Pulled([stored_setup.no_source(setups, leg.index), *notes], denied=True)
    notes += [(f"  ignored: a stored Setup named '{printable(m)}' - no master key holder "
               "pushed it") for m in ignored]
    return source, entry


def _restore(leg: Leg, pulling: Pulling, source: str, entry: SetupEntry,
             notes: list[str]) -> Pulled:
    try:
        stored = archive.get_setup(leg.dest, leg.master, source)
    except archive.ObjectRefused as exc:
        return Pulled([f"Setup: not restored - {printable(str(exc))}", *notes], denied=True)
    manifest = mf.read(stored)
    why = stored_setup.freshness(stored, source, entry) or (
        printable(f"the stored Setup's {manifest}") if isinstance(manifest, str) else None)
    if why is not None or isinstance(manifest, str):
        return Pulled([f"Setup: not restored - {why}", *notes], denied=True)
    writes, refused = stored_setup.writes(manifest, stored, leg.home,
                                           pulling.choice.adapters, pulling.choice.categories)
    notes += [f"  not restored: {printable(label)}: {printable(why)}" for label, why in refused]
    do, skip = fs.plan(writes, leg.home, force=pulling.force)
    said = [f"  write    ~/{printable(rel_to_home(t, leg.home))}  <- "
            f"{printable(archive.setup_prefix(source))}/{printable(rel)}" for t, rel in do]
    written = _written(leg, pulling, do, stored, notes) if leg.apply else len(do)
    notes += [(f"  skipped: ~/{printable(rel_to_home(t, leg.home))} - {printable(owner)} "
               "holds it (--force writes through)") for t, _, owner in skip]
    head = (f"Setup: {'restored' if leg.apply else 'to restore'} from machine "
            f"'{printable(source)}' (pushed {printable(entry.pushed_at)}): "
            f"{counted(written, 'file')} {'written' if leg.apply else 'to write'}")
    short = bool(refused or skip) or written < len(do)
    mark = (_settled(leg.home, pulling.choice, entry.stamp, set(stored), short=short)
            if leg.apply else None)
    return Pulled([*(said if pulling.choice.verbose else []), head, *notes],
                  restored=leg.apply, mark=mark)


def _written(leg: Leg, pulling: Pulling, do: list[tuple[Path, str]],
             stored: Mapping[str, bytes], notes: list[str]) -> int:
    identities = config.state_identities(leg.home)
    written = 0
    backed_up = False
    for target, rel in do:
        backup = pulling.backups / rel_to_home(target, leg.home)
        why = _restored(target, stored[rel], leg.home, pulling, identities)
        if why is not None:
            notes.append(f"  not restored: ~/{printable(rel_to_home(target, leg.home))}: "
                         f"{printable(why)}")
            continue
        written += 1
        backed_up |= backup.exists() or backup.is_symlink()
    if backed_up:
        notes.append(f"  files it replaced are backed up under {printable(str(pulling.backups))}")
    return written


def _settled(home: Path, choice: setup.Choice, stamp: str, stored: set[str], *,
             short: bool) -> SetupMark | None:
    """The Setup mark a whole pull leaves (ADR-0015). A Setup that did not land whole, or a
    machine holding Setup files the stored one never had, keeps the stamp with a digest that
    matches nothing: this machine has seen that Setup and does not hold it."""
    c = setup.collect(home, choice.adapters) if choice.whole else None
    if not isinstance(c, setup.Collected):
        return None
    return SetupMark(stamp, "" if short or set(c.files) - stored else setup.digest(c))
