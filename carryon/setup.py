"""A Setup: this machine's agent config, capability and knowledge, read into memory.

`collect` reads what each Adapter declares, fail-closed (ADR-0001): a path the Setup may not
carry refuses the whole collection before a byte is read (ADR-0008), and a file that will not
read is skipped and named. Nothing is staged on disk: a push seals what was read, `status`
hashes it, and only `carryon capture` writes it out, to the directory the user named.
"""

import hashlib
import json
from collections.abc import Collection, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path, PurePath
from typing import TypeAlias

from carryon import __version__, config, development, fs
from carryon import manifest as mf
from carryon.adapters import present
from carryon.model import SETUP_CATEGORIES, Adapter, Chats, Excluded, File, JsonStrip, Skills, Tree
from carryon.secrets import scan
from carryon.text import printable

Unsafe: TypeAlias = tuple[str, str, str]  # (the item's src, a path it reads, why it may not)
Carried: TypeAlias = File | Tree | JsonStrip | Skills


@dataclass
class Collected:
    """What a collection read: the Manifest, the files under their Setup paths, and the notes."""

    manifest: mf.Manifest
    files: dict[str, bytes] = field(default_factory=dict[str, bytes])
    sources: dict[str, Path] = field(default_factory=dict[str, Path])  # for the capture's modes
    skipped: list[tuple[str, str]] = field(default_factory=list[tuple[str, str]])
    declined: list[str] = field(default_factory=list[str])
    findings: list[tuple[str, list[str]]] = field(default_factory=list[tuple[str, list[str]]])
    log: list[str] = field(default_factory=list[str])  # the per-item lines --verbose prints


@dataclass(frozen=True)
class Choice:
    """What a command carries: the Setup categories and agents chosen, from these Adapters."""

    adapters: Mapping[str, Adapter]
    categories: frozenset[str]  # empty: no Setup category was chosen
    agents: frozenset[str] | None = None
    verbose: bool = False
    in_sync: bool = False

    @property
    def whole(self) -> bool:
        return self.categories == frozenset(SETUP_CATEGORIES) and self.agents is None


# --- what a Setup may read at all (ADR-0008) ---------------------------------------------------


def state_reads(home: Path, adapters: Mapping[str, Adapter], categories: Collection[str],
                agents: Collection[str] | None = None) -> list[Unsafe]:
    """Every path a collection would read that a Setup must not carry; empty means none."""
    identities = config.state_identities(home)
    return [(item.src, rel, why)
            for key, adapter in sorted(adapters.items()) if agents is None or key in agents
            for item in adapter.items
            if not isinstance(item, Chats) and item.category in categories
            for rel, why in config.unsafe_reads(item.src, home, identities, item.kind)]


def refusal_lines(found: list[Unsafe], verb: str) -> list[str]:
    lines = [f"Setup: not {verb} - carryon won't carry these paths:"]
    for src, rel, why in found:
        inside = f" (in ~/{printable(src)})" if src != rel else ""
        lines.append(f"  ~/{printable(rel)}{inside}: {printable(why)}")
    return [*lines, "  Remove the link, or drop the path from `carry`."]


# --- the walk ----------------------------------------------------------------------------------


def tree_files(root: Path) -> tuple[list[Path], list[tuple[Path, str]]]:
    """(the ordinary files under `root`, (path, why) for each one that is not readable as one)."""
    files: list[Path] = []
    skipped: list[tuple[Path, str]] = []
    try:
        listed = sorted(root.rglob("*"))
    except OSError as exc:
        return [], [(root, f"this machine would not list it ({fs.why_failed(exc)})")]
    for path in listed:
        if ".git" in path.parts:
            continue
        kind = fs.kind_of(path)
        if kind == "file":
            files.append(path)
        elif isinstance(kind, fs.Refused):
            skipped.append((path, kind.why))
        elif kind == "other":
            skipped.append((path, "not an ordinary file - a socket, a device or a named pipe"))
        elif kind == "absent":
            skipped.append((path, "a link whose target is not there"))
    return files, skipped


def _workshop(root: Path, files: list[Path]) -> tuple[list[Path], list[Path]]:
    """(the files carried, the development directories left behind) (ADR-0013)."""
    carried: list[Path] = []
    declined: set[Path] = set()
    for path in files:
        prefix: PurePath | None = development.workshop_prefix(path.relative_to(root))
        if prefix is None:
            carried.append(path)
        else:
            declined.add(root / prefix)
    return carried, sorted(declined)


@dataclass
class _Walk:
    home: Path
    identities: config.StateIdentities
    out: Collected
    vouched: bool = True

    def named(self, path: Path) -> str:
        return path.relative_to(self.home).as_posix() if path.is_relative_to(self.home) \
            else str(path)

    def say(self, line: str) -> None:
        self.out.log.append(printable(line))

    def skip(self, label: str, why: str) -> None:
        self.say(f"        -- {label}  skipped: {why}")
        self.out.skipped.append((label, why))

    def read(self, path: Path, label: str) -> bytes | None:
        data, why = config.read_carryable(path, self.home, self.identities)
        if data is None:
            self.skip(label, why or "it will not read")
        return data

    def keep(self, rel: str, data: bytes, label: str, source: Path) -> None:
        if hits := scan(data):
            self.out.findings.append((label, hits))
        self.out.files[rel] = data
        self.out.sources[rel] = source

    def tree(self, root: Path, dst: str) -> int:
        """Read every file under `root` into `dst`; the number read."""
        files, skipped = tree_files(root)
        if self.vouched:
            files, declined = _workshop(root, files)
            for path in declined:
                self.say(f"        ..  {self.named(path)}  left behind: {development.WHAT}")
                self.out.declined.append(self.named(path))
        for path in files:
            if (data := self.read(path, self.named(path))) is not None:
                self.keep(f"{dst}/{path.relative_to(root).as_posix()}", data,
                          self.named(path), path)
        for path, why in skipped:
            self.skip(self.named(path), why)
        return len(files)


def _json_object(data: bytes) -> dict[str, object] | str:
    try:
        loaded: object = json.loads(data.decode())
    except (ValueError, RecursionError) as exc:
        return f"it is not the JSON this item strips keys from ({exc})"
    return {**loaded} if isinstance(loaded, dict) else "it holds no JSON object"


def _file(w: _Walk, item: File | JsonStrip, src: Path) -> mf.Record | None:
    data = w.read(src, item.src)
    if data is None:
        return None
    removed: list[str] = []
    if isinstance(item, JsonStrip):
        loaded = _json_object(data)
        if isinstance(loaded, str):
            w.skip(item.src, loaded)
            return None
        removed = sorted(k for k in loaded if k in item.strip)
        data = json.dumps({k: v for k, v in loaded.items() if k not in item.strip},
                          indent=2).encode()
    stripped = f" [stripped: {', '.join(removed)}]" if removed else ""
    w.say(f"      {item.src:<46} {len(data) / 1024:>7.1f}K  {item.note}{stripped}")
    w.keep(item.dst, data, item.src, src)
    return mf.Record(item.src, item.dst, item.kind, item.category, item.note,
                     stripped_keys=tuple(removed))


def _tree(w: _Walk, item: Tree, src: Path) -> mf.Record:
    count = w.tree(src, item.dst)
    w.say(f"      {item.src:<46} {count:>3} files  {item.note}")
    return mf.Record(item.src, item.dst, item.kind, item.category, item.note)


def _skill_entries(w: _Walk, item: Skills, src: Path) -> tuple[list[Path], list[str],
                                                                dict[str, str]]:
    """(directories carried, links into the shared store, links anywhere else -> target)."""
    store = (w.home / item.resolvable_via).resolve() if item.resolvable_via else None
    owned: list[Path] = []
    linked: list[str] = []
    external: dict[str, str] = {}
    try:
        listed = sorted(src.iterdir(), key=lambda p: p.name)
    except OSError as exc:
        w.skip(item.src, f"this machine would not list it ({fs.why_failed(exc)})")
        return [], [], {}
    for path in listed:
        try:
            if not path.is_symlink():
                owned += [path] if path.is_dir() else []
            elif store is not None and store in path.resolve().parents:
                linked.append(path.name)
            else:
                external[path.name] = str(path.resolve())
        except (OSError, RuntimeError, ValueError) as exc:
            w.skip(w.named(path), f"this machine would not look at it ({exc})")
    return owned, linked, external


def _skills(w: _Walk, item: Skills, src: Path) -> mf.Record:
    """Real directories are carried; a link into the shared store re-resolves; any other link
    is someone else's, named and left."""
    owned, linked, external = _skill_entries(w, item, src)
    w.say(f"      {item.src:<46} {len(owned):>3} carried, {len(linked)} re-resolvable, "
          f"{len(external)} external")
    for path in owned:
        w.say(f"        + {path.name}  (no upstream - lost if not carried)")
        _ = w.tree(path, f"{item.dst}/{path.name}")
    for name, target in external.items():
        w.say(f"        ~ {name}  managed elsewhere: {target}")
    return mf.Record(item.src, item.dst, item.kind, item.category, item.note,
                     carried=tuple(p.name for p in owned), re_resolvable=tuple(linked),
                     external=tuple(external.items()))


def _carry(w: _Walk, item: Carried, src: Path) -> mf.Record | None:
    match item:
        case File() | JsonStrip():
            return _file(w, item, src)
        case Tree():
            return _tree(w, item, src)
        case Skills():
            return _skills(w, item, src)


def _agent(w: _Walk, adapter: Adapter, categories: Collection[str]) -> mf.Agent:
    items: list[mf.Record] = []
    absent: list[str] = []
    drift: list[str] = []
    declined = len(w.out.declined)
    for item in adapter.items:
        if isinstance(item, Chats) or item.category not in categories:
            continue
        src = w.home / item.src
        if not present(src):
            absent.append(item.src)
            drift += [item.src] if item.required else []
        elif isinstance(item, Tree) and tree_files(src) == ([], []):
            absent.append(f"{item.src} (empty)")
        elif (record := _carry(w, item, src)) is None:
            absent.append(f"{item.src} (this machine would not hand it over)")
        else:
            items.append(record)
    if not items:
        w.say("      (nothing in the selected categories)")
    for missing in drift:
        w.say(f"      !!  {missing} is missing - {adapter.name} may have moved it")
    left = tuple(Excluded(path, development.WHAT, development.WHY)
                 for path in w.out.declined[declined:])
    return mf.Agent(adapter.name, adapter.verified_against, adapter.platforms, tuple(items),
                    tuple(absent), tuple(drift), adapter.exclude + left)


def collect(home: Path, adapters: Mapping[str, Adapter],
            categories: Collection[str] = SETUP_CATEGORIES,
            agents: Collection[str] | None = None) -> Collected | list[Unsafe]:
    """This machine's Setup, or every path it would read that a Setup must not carry."""
    if unsafe := state_reads(home, adapters, categories, agents):
        return unsafe
    now = datetime.now(UTC).isoformat(timespec="seconds")
    w = _Walk(home, config.state_identities(home),
              Collected(mf.Manifest(__version__, now, str(home), tuple(sorted(categories)))))
    for key, adapter in adapters.items():
        if agents is not None and key not in agents:
            continue
        if not present(home / adapter.detect):
            w.say(f"  --  {adapter.name}: not set up here, skipped")
            continue
        w.say(f"  {adapter.name}  ({key})")
        w.vouched = adapter.vouched
        w.out.manifest.agents[key] = _agent(w, adapter, categories)
        w.say("")
    return w.out


def digest(c: Collected) -> str:
    """What the Setup mark records (ADR-0015): every file's hash, and each item's shape."""
    shape = {key: [{k: v for k, v in mf.record_json(r).items() if k != "note"}
                   for r in agent.items] for key, agent in c.manifest.agents.items()}
    files = {rel: hashlib.sha256(data).hexdigest() for rel, data in c.files.items()}
    body = json.dumps({"files": files, "agents": shape}, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(body.encode()).hexdigest()


def digest_here(home: Path, adapters: Mapping[str, Adapter]) -> str | None:
    """This machine's whole Setup's digest, or None when a push would refuse it."""
    c = collect(home, adapters)
    return digest(c) if isinstance(c, Collected) else None


def would_decline(adapter: Adapter, home: Path) -> list[str]:
    """The development directories a collection leaves behind under this Adapter (doctor)."""
    if not adapter.vouched:
        return []
    found: set[Path] = set()
    for item in adapter.items:
        if isinstance(item, Tree | Skills):
            src = home / item.src
            roots = [src] if isinstance(item, Tree) else _skill_dirs(src)
            for root in roots:
                found.update(_workshop(root, tree_files(root)[0])[1])
    return sorted(p.relative_to(home).as_posix() if p.is_relative_to(home) else str(p)
                  for p in found)


def _skill_dirs(src: Path) -> list[Path]:
    try:
        return [p for p in sorted(src.iterdir()) if not p.is_symlink() and p.is_dir()]
    except OSError:
        return []
