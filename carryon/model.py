"""The types carryon reads: Adapter declarations and the config, and the parser for the config."""

import dataclasses
import fnmatch
import json
import socket
from collections.abc import Mapping, Sequence
from dataclasses import KW_ONLY, dataclass, field
from typing import Final, Literal, NoReturn, TypeAlias, TypeGuard

SetupCategory: TypeAlias = Literal["config", "capability", "knowledge"]
Category: TypeAlias = SetupCategory | Literal["history"]
Layout: TypeAlias = Literal["claude-projects", "codex-rollouts"]
Platform: TypeAlias = Literal["darwin", "linux", "win32"]

CONFIG: Final = "config"
CAPABILITY: Final = "capability"
KNOWLEDGE: Final = "knowledge"
HISTORY: Final = "history"
SETUP_CATEGORIES: Final[tuple[SetupCategory, ...]] = (CONFIG, CAPABILITY, KNOWLEDGE)
CATEGORIES: Final[tuple[Category, ...]] = (*SETUP_CATEGORIES, HISTORY)
PLATFORMS: Final[tuple[Platform, ...]] = ("darwin", "linux", "win32")
NAME_MAX: Final = 255


def is_object(value: object) -> TypeGuard[dict[str, object]]:
    """A JSON object: its keys are always strings."""
    return isinstance(value, dict)


def is_list(value: object) -> TypeGuard[list[object]]:
    return isinstance(value, list)


@dataclass(frozen=True)
class _Carried:
    """A path under $HOME (src) and where it sits in a captured Setup (dst)."""

    src: str
    dst: str
    category: SetupCategory
    note: str
    _: KW_ONLY
    required: bool = False  # missing on an installed agent means layout drift


@dataclass(frozen=True)
class File(_Carried):
    kind: Literal["file"] = field(default="file", init=False)


@dataclass(frozen=True)
class Tree(_Carried):
    kind: Literal["tree"] = field(default="tree", init=False)


@dataclass(frozen=True)
class JsonStrip(_Carried):
    strip: tuple[str, ...] = ()  # top-level keys dropped before it is carried
    kind: Literal["json-strip"] = field(default="json-strip", init=False)


@dataclass(frozen=True)
class Skills(_Carried):
    resolvable_via: str = ""  # the store whose symlinks re-resolve rather than travel
    kind: Literal["skills"] = field(default="skills", init=False)


@dataclass(frozen=True)
class Chats:
    """Where an agent keeps its Sessions, and which on-disk shape they follow."""

    src: str
    dst: str
    note: str
    _: KW_ONLY
    layout: Layout
    required: bool = False
    category: Literal["history"] = field(default=HISTORY, init=False)
    kind: Literal["chats"] = field(default="chats", init=False)


Item: TypeAlias = File | Tree | JsonStrip | Skills | Chats


@dataclass(frozen=True)
class Excluded:
    path: str
    what: str
    why: str


@dataclass(frozen=True, kw_only=True)
class Adapter:
    """Where one agent keeps its data and which of it is carried (CONTEXT.md: Adapter)."""

    key: str
    name: str
    detect: str  # a path under $HOME whose presence means installed
    verified_against: str  # the version and OS it was checked on
    items: tuple[Item, ...] = ()
    exclude: tuple[Excluded, ...] = ()
    platforms: tuple[Platform, ...] = ("darwin",)
    known_entries: tuple[str, ...] = ()  # fnmatch patterns; anything else is drift
    vouched: bool = True  # False only for paths the user handpicked (ADR-0013)


def apply_excludes(
    adapters: Mapping[str, Adapter], patterns: Sequence[str]
) -> tuple[dict[str, Adapter], list[str]]:
    """Drop every item whose src matches a pattern; also return the patterns that matched none."""
    matched = {p for a in adapters.values() for i in a.items for p in patterns
               if fnmatch.fnmatchcase(i.src, p)}
    kept = {key: dataclasses.replace(a, items=tuple(
        i for i in a.items if not any(fnmatch.fnmatchcase(i.src, p) for p in patterns)))
        for key, a in adapters.items()}
    return kept, [p for p in patterns if p not in matched]


@dataclass(frozen=True, kw_only=True)
class Config:
    """~/.carryon/config.json."""

    machine: str
    destination: str = ""
    excludes: tuple[str, ...] = ()
    carry: tuple[str, ...] = ()

    @staticmethod
    def default() -> "Config":
        return Config(machine=socket.gethostname())


_SETTINGS: Final = ("version", "destination", "machine", "excludes", "carry")


def machine_name_refusal(name: str) -> str | None:
    """Why `name` cannot name a machine's Setup under carryon/setups/, or None."""
    rules = (
        (not name.strip(), ("a machine's name is a directory under carryon/setups/ in "
                            "the Archive, and that names nothing")),
        (not _encodes(name) or "\x00" in name or "\\" in name,
         "it holds a character this machine cannot write out"),
        ("/" in name, ("that is a path, not a name - a '/' would nest its Setup "
                       "where no other machine looks for it")),
        (name in (".", ".."), "that is a directory reference, not a machine name"),
        (_encodes(name) and len(name.encode()) > NAME_MAX,
         "that is longer than any filesystem holds as a directory name"),
    )
    return next((why for broken, why in rules if broken), None)


def _encodes(text: str) -> bool:
    try:
        _ = text.encode()
    except UnicodeEncodeError:
        return False
    return True


def _fail(key: str, why: str) -> NoReturn:
    raise SystemExit(f"config.json: {key!r} {why}")


def _strings(stored: Mapping[str, object], key: str) -> tuple[str, ...]:
    value = stored.get(key, [])
    if not is_list(value):
        _fail(key, "must be a list of non-empty strings")
    strings = tuple(v for v in value if isinstance(v, str) and v)
    if len(strings) != len(value):
        _fail(key, "must be a list of non-empty strings")
    return strings


def _machine(stored: Mapping[str, object]) -> str:
    machine = stored.get("machine", socket.gethostname())
    why = (machine_name_refusal(machine) if isinstance(machine, str)
           else "a machine's name is a string")
    if why is not None or not isinstance(machine, str):
        _fail("machine", f"{why}. Name this machine explicitly: `carryon init --machine NAME`")
    return machine


def parse_config(stored: Mapping[str, object]) -> Config:
    """A Config from config.json's object, or SystemExit naming the setting that is wrong."""
    unknown = sorted(set(stored) - set(_SETTINGS))
    if unknown:
        _fail(unknown[0], "is not a carryon setting")
    version = stored.get("version", 1)
    if version != 1 or isinstance(version, bool):
        _fail("version", f"must be 1, got {version!r}")
    destination = stored.get("destination", "")
    if not isinstance(destination, str):
        _fail("destination", "must be a destination spec string")
    return Config(machine=_machine(stored), destination=destination,
                  excludes=_strings(stored, "excludes"), carry=_strings(stored, "carry"))


def dump_config(cfg: Config) -> str:
    return json.dumps({"version": 1, "destination": cfg.destination, "machine": cfg.machine,
                       "excludes": list(cfg.excludes), "carry": list(cfg.carry)}, indent=2) + "\n"
