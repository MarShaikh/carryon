"""The Archive's layout on a Destination, and the sealed Index at its head (ADR-0003, ADR-0014).

This is the one module that spells a key under 'carryon/'. Every object is sealed under a
label naming what it is, so a Destination cannot serve one object's bytes at another's key,
and is named by an HMAC of that label, so the Destination never learns a Session UUID or a
project path. A Setup is one sealed object per machine; the Index's stamp says which one is
current, because a versioned Destination keeps every Setup it ever held and all of them open.
"""

import json
import secrets
import string
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final, Literal

from carryon import crypto, tars
from carryon.destinations import Destination, Key, missing_container, parse_key
from carryon.entries import Catalogue, HistoryEntry, SetupEntry, entry_json, typed_entry
from carryon.model import is_object
from carryon.text import printable

PREFIX: Final = "carryon"
INDEX_KEY: Final = PREFIX + "/index.enc"
SESSIONS_PREFIX: Final = PREFIX + "/sessions/"
PROJECTS_PREFIX: Final = PREFIX + "/projects/"
SETUPS_PREFIX: Final = PREFIX + "/setups/"
PAIR_PREFIX: Final = PREFIX + "/pair/"
PROBE_PREFIX: Final = PREFIX + "/probe-"
INDEX_VERSION: Final = 1
INDEX_LABEL: Final = "index"
PROBE_BYTES: Final = 32
SETUP_STAMP_NAME: Final = "SETUP.stamp"
SETUP_STAMP_VERSION: Final = 1
_LOCATOR_CHARS = frozenset(string.ascii_uppercase + string.digits)

CATALOGUES: Final[tuple[Catalogue, ...]] = ("sessions", "projects", "setups")
_RESTORE_EARLIER = ("It was sealed under this recovery key, so it was written by a machine "
                    "that holds it - restore an earlier copy of the Archive, or push from a "
                    "machine whose Index is intact.")


ObjectRefused = tars.ObjectRefused


class SetupMissing(ObjectRefused):
    """The Archive holds no Setup for that machine."""


# --- the Index ---------------------------------------------------------------------------------

@dataclass(frozen=True)
class IndexRefusal:
    """An entry the Index holds and this machine will not use. It is sealed back unchanged."""

    catalogue: Catalogue
    key: str
    entry: object
    why: str


@dataclass
class Index:
    revision: int = 0  # 0: no Index yet
    sessions: dict[str, HistoryEntry] = field(default_factory=dict[str, HistoryEntry])
    projects: dict[str, HistoryEntry] = field(default_factory=dict[str, HistoryEntry])
    setups: dict[str, SetupEntry] = field(default_factory=dict[str, SetupEntry])
    refused: tuple[IndexRefusal, ...] = ()
    extra: dict[str, object] = field(default_factory=lambda: {"version": INDEX_VERSION})

    @property
    def absent(self) -> bool:
        return self.revision == 0

    def history(self, name: Literal["sessions", "projects"]) -> dict[str, HistoryEntry]:
        return self.sessions if name == "sessions" else self.projects

    def keys(self, name: Catalogue) -> set[str]:
        return set(self.setups if name == "setups" else self.history(name))


def key_refusal(catalogue: Catalogue, key: str) -> str | None:
    """Why `key` cannot name an entry: it seals and names an object, and a Session's is a dir."""
    try:
        _ = key.encode()
    except UnicodeEncodeError:
        return ("a string this machine cannot encode - it holds an unpaired surrogate, which is "
                "legal JSON and legal in a Python str and is neither a name nor a label carryon "
                "can write")
    if catalogue != "sessions":
        return None
    if not key or key in (".", "..") or "/" in key:
        return "not a name one directory can be called"
    return "a name holding a NUL" if "\x00" in key else None


def _revision(value: object) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else 0


def parse_index(raw: bytes) -> Index:
    """The Index from its unsealed bytes. Entries it cannot use are kept aside, named."""
    try:
        loaded: object = json.loads(raw.decode())
    except (ValueError, RecursionError) as exc:
        raise SystemExit(f"the Archive's Index at {INDEX_KEY} opened but will not parse "
                         f"({exc}). {_RESTORE_EARLIER}") from exc
    if not is_object(loaded):
        raise SystemExit(f"the Archive's Index at {INDEX_KEY} is not a JSON object - restore "
                         "an earlier copy of the Archive")
    index = Index(revision=_revision(loaded.get("revision")), extra={
        k: v for k, v in loaded.items() if k not in (*CATALOGUES, "revision")})
    refused: list[IndexRefusal] = []
    for name in CATALOGUES:
        entries = loaded.get(name, {})
        if not is_object(entries):
            raise SystemExit(f"the Archive's Index at {INDEX_KEY} opened, but its '{name}' "
                             f"catalogue is a {type(entries).__name__} where carryon writes an "
                             f"object keyed by name. {_RESTORE_EARLIER}")
        for key, entry in entries.items():
            typed = typed_entry(name, key_refusal(name, key), entry)
            if isinstance(typed, SetupEntry):
                index.setups[key] = typed
            elif isinstance(typed, HistoryEntry) and name != "setups":
                index.history(name)[key] = typed
            else:
                refused.append(IndexRefusal(name, key, entry, (
                    f"{typed}. It was sealed under this recovery key, so a machine that holds it "
                    "wrote this - nothing was restored or replaced for it, and carryon will not "
                    "delete a record it could not read. Push again from a machine that still "
                    "holds what it names to write a fresh entry, or restore an earlier copy of "
                    "the Archive.")))
    index.refused = tuple(refused)
    return index


def load_index(dest: Destination, master_key: bytes) -> Index:
    """The Archive's Index, an empty one for a fresh Archive, or SystemExit."""
    blob = dest.read(INDEX_KEY)
    if blob is None:
        if dest.list(SESSIONS_PREFIX) or dest.list(PROJECTS_PREFIX):
            raise SystemExit(
                f"the Archive holds encrypted Session objects but no Index at {INDEX_KEY}. "
                "Every push that writes a Session writes the Index too, so it has been deleted "
                "at the Destination; treating this as a fresh Archive would make a pull restore "
                "nothing while reporting success, and a push re-seal an empty catalogue over "
                "every stored Session. Restore an earlier copy of the Archive (a git Destination "
                "keeps one in its history); if the loss was deliberate, delete the Archive's "
                "carryon/ objects as well and push afresh.")
        return Index()
    try:
        raw = crypto.unseal(blob, master_key, INDEX_LABEL)
    except crypto.CryptoError:
        raise SystemExit(
            f"could not open the Archive's Index at {INDEX_KEY}: this is the wrong recovery key, "
            "the Archive was not written by carryon, or what the Destination served is not the "
            "Index it was given") from None
    return parse_index(raw)


def save_index(dest: Destination, master_key: bytes, index: Index) -> None:
    """Seal the Index at the next revision, with every refused entry put back as it was."""
    payload: dict[str, object] = {**index.extra, "revision": index.revision + 1}
    for name in CATALOGUES:
        bad = next((k for k in index.keys(name) if key_refusal(name, k) is not None), None)
        if bad is not None:
            raise SystemExit(
                f"carryon will not seal an Index it could not open again: its '{name}' "
                f"catalogue is keyed by {printable(bad)}, and that is {key_refusal(name, bad)}. "
                "Nothing was written, so the Archive's Index is untouched - but this is a bug in "
                "carryon; please report the name above.")
        kept = {r.key: r.entry for r in index.refused if r.catalogue == name}
        entries = index.setups if name == "setups" else index.history(name)
        payload[name] = {**kept, **{k: entry_json(e) for k, e in entries.items()}}
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    dest.write(INDEX_KEY, crypto.seal(raw, master_key, INDEX_LABEL))
    index.revision += 1


# --- probing a Destination (ADR-0011) ----------------------------------------------------------

def occupied(dest: Destination) -> bool:
    return dest.read(INDEX_KEY) is not None or bool(dest.list(PREFIX + "/"))


def reachable(dest: Destination) -> str | None:
    """None when random bytes written under a random name read back and delete; else why not."""
    key = PROBE_PREFIX + secrets.token_hex(16)
    absent = missing_container(dest, key)
    if absent is not None:
        return absent
    payload = secrets.token_bytes(PROBE_BYTES)
    try:
        dest.write(key, payload)
    except (OSError, SystemExit) as exc:
        return f"the probe's write did not land - {exc}"
    try:
        served = dest.read(key)
    except (OSError, SystemExit) as exc:
        served, why = None, f"the probe was written and the read back failed - {exc}"
    else:
        why = None if served == payload else (
            "the probe was written and the read back served "
            + ("nothing at all" if served is None else "something other than what went up"))
    if _try_delete(dest, key):
        return why
    return (f"{why or 'the probe was written and read back'}, and the delete of "
            f"{printable(key)} did not go through - that object is still in the Archive and "
            "carryon cannot remove it")


def _try_delete(dest: Destination, key: str) -> bool:
    try:
        return dest.delete(key)
    except (OSError, SystemExit):
        return False


# --- sealed objects ----------------------------------------------------------------------------

def session_label(uuid: str) -> str:
    return "session:" + uuid


def project_label(cwd: str) -> str:
    return "project:" + cwd


def setup_label(machine: str) -> str:
    return "setup:" + machine


def session_key(master_key: bytes, uuid: str) -> Key:
    return parse_key(f"{SESSIONS_PREFIX}{crypto.hmac_name(master_key, session_label(uuid))}"
                     ".tar.enc")


def project_key(master_key: bytes, cwd: str) -> Key:
    return parse_key(f"{PROJECTS_PREFIX}{crypto.hmac_name(master_key, project_label(cwd))}"
                     ".tar.enc")


def setup_prefix(machine: str) -> str:
    return SETUPS_PREFIX + machine


def setup_key(machine: str) -> str:
    return setup_prefix(machine) + ".tar.enc"


def pairing_key(locator: str) -> Key:
    canon = "".join(locator.split()).replace("-", "").upper()
    if not canon or not set(canon) <= _LOCATOR_CHARS:
        raise ValueError(f"bad pairing locator: {locator!r}")
    return parse_key(PAIR_PREFIX + canon + ".enc")


def put_pairing(dest: Destination, locator: str, wrapped_blob: bytes) -> None:
    dest.write(pairing_key(locator), wrapped_blob)


def put_session(dest: Destination, master_key: bytes, uuid: str, tar_bytes: bytes) -> Key:
    key = session_key(master_key, uuid)
    dest.write(key, crypto.seal(tar_bytes, master_key, session_label(uuid)))
    return key


def put_project(dest: Destination, master_key: bytes, cwd: str, tar_bytes: bytes) -> Key:
    key = project_key(master_key, cwd)
    dest.write(key, crypto.seal(tar_bytes, master_key, project_label(cwd)))
    return key


def get_session(dest: Destination, master_key: bytes, uuid: str, object_key: object) -> bytes:
    return _get(dest, master_key, object_key, session_label(uuid))


def get_project(dest: Destination, master_key: bytes, cwd: str, object_key: object) -> bytes:
    return _get(dest, master_key, object_key, project_label(cwd))


def _get(dest: Destination, master_key: bytes, object_key: object, label: str) -> bytes:
    """The unsealed object the Index names, or ObjectRefused saying why not."""
    try:
        key = parse_key(object_key) if isinstance(object_key, str) else None
    except ValueError:
        key = None
    if key is None:
        raise ObjectRefused(
            f"the Index names {object_key!r} as the object holding {label!r}, and that is not a "
            "key any Archive can hold. Nothing was read for it; push again from a machine that "
            "holds the master key to write a fresh Index.")
    try:
        blob = dest.read(key)
    except SystemExit as exc:
        raise ObjectRefused(f"the Destination failed while serving {key}: {exc} Nothing was "
                            "read for it; try again once the Destination is reachable.") from exc
    if blob is None:
        raise ObjectRefused(
            f"the Index refers to {key} but the Archive does not hold it - if the Destination "
            "is a synced folder it may still be syncing; try again once it settles")
    try:
        return crypto.unseal(blob, master_key, label)
    except crypto.CryptoError as exc:
        raise ObjectRefused(
            f"{key} failed its integrity check ({exc}). The key is right, so it was changed or "
            "damaged at the Destination; nothing was restored from it.") from exc


# --- Setups ------------------------------------------------------------------------------------

def put_setup(dest: Destination, master_key: bytes, machine: str, local_dir: Path | str) -> None:
    """Seal the staged Setup tree as one object (ADR-0014)."""
    root = Path(local_dir)
    entries = [(path.relative_to(root).as_posix(), path.read_bytes())
               for path in sorted(root.rglob("*")) if path.is_file() and not path.is_symlink()]
    sealed = crypto.seal(tars.pack(entries), master_key, setup_label(machine))
    dest.write(setup_key(machine), sealed)


def get_setup(dest: Destination, master_key: bytes, machine: str, local_dir: Path | str) -> None:
    """Unseal a machine's Setup into `local_dir`, or ObjectRefused / SetupMissing."""
    named = f"machine '{printable(machine)}'"
    try:
        blob = dest.read(setup_key(machine))
    except (ValueError, OSError, SystemExit) as exc:
        if isinstance(exc, ObjectRefused):
            raise
        raise ObjectRefused(f"the Destination failed while serving the Setup for {named}: "
                            f"{exc}") from exc
    if blob is None:
        raise SetupMissing(f"the Archive holds no Setup for {named}")
    try:
        tar_bytes = crypto.unseal(blob, master_key, setup_label(machine))
    except crypto.CryptoError as exc:
        raise ObjectRefused(f"the stored Setup for {named} failed its integrity check ({exc}). "
                            "The key is right, so it was changed or damaged at the Destination; "
                            "nothing was restored from it.") from exc
    try:
        _ = tars.unpack_into(tar_bytes, local_dir, what=setup_key(machine))
    except (ValueError, OSError) as exc:
        raise ObjectRefused(f"the stored Setup for {named} could not be laid out for reading: "
                            f"{exc}") from exc


def stamp_bytes(pushed_at: str, stamp: str) -> bytes:
    return json.dumps({"version": SETUP_STAMP_VERSION, "pushed_at": pushed_at, "stamp": stamp},
                      sort_keys=True, separators=(",", ":")).encode()


def read_stamp(raw: bytes | None) -> dict[str, str] | None:
    """{'pushed_at', 'stamp'} from a SETUP.stamp, or None when it is missing, malformed or empty."""
    try:
        doc: object = json.loads(raw.decode()) if raw is not None else None
    except (ValueError, RecursionError):
        return None
    if not is_object(doc):
        return None
    pushed_at, stamp = doc.get("pushed_at"), doc.get("stamp")
    if isinstance(pushed_at, str) and isinstance(stamp, str) and stamp:
        return {"pushed_at": pushed_at, "stamp": stamp}
    return None
