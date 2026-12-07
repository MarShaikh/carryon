"""What every command shares: the flags it reads, the Destination it opens, the key it needs."""

import argparse
from collections.abc import Collection, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import cast

from carryon import config, crypto, destinations, fs, keyring, rekey
from carryon.adapters import ADAPTERS
from carryon.destinations import Destination
from carryon.model import (
    CATEGORIES,
    HISTORY,
    SETUP_CATEGORIES,
    Adapter,
    Config,
    apply_excludes,
    machine_name_refusal,
)
from carryon.text import counted, printable


def flag(args: argparse.Namespace, name: str) -> bool:
    return bool(getattr(args, name, False))


def text(args: argparse.Namespace, name: str) -> str | None:
    value: object = getattr(args, name, None)
    return None if value is None else str(value)


def texts(args: argparse.Namespace, name: str) -> list[str] | None:
    """A repeated flag's values: argparse gives a list, and a caller may give a tuple."""
    value: object = getattr(args, name, None)
    if not isinstance(value, list | tuple):
        return None
    return [str(item) for item in cast("Sequence[object]", value)]


def utc_now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def subset(value: str | None, known: Collection[str], label: str) -> frozenset[str] | None:
    """A comma-separated flag value as a validated set, or None for 'all'.

    The one subset parser, so `all` means the same everywhere: None, which is what every gate
    downstream reads as everything. `all` is a category word only: a registry key spelled 'all'
    stays selectable on --agent. A value that names nothing - '', or the ',' an empty shell
    variable joins to - is refused rather than read as everything or as nothing.
    """
    if value is None:
        return None
    chosen = frozenset(v.strip() for v in value.split(",") if v.strip())
    if not chosen:
        raise SystemExit(f"--{label} is empty; omit it for all, or choose from: "
                         f"{', '.join(known)}")
    all_ok = label == "category"
    unknown = chosen - set(known) - ({"all"} if all_ok else set())
    if unknown:
        plural = "categories" if label == "category" else f"{label}s"
        raise SystemExit(f"unknown {label}: {', '.join(sorted(unknown))}\n"
                         f"known {plural}: {', '.join(known)}")
    return None if all_ok and "all" in chosen else chosen


@dataclass(frozen=True)
class Wanted:
    """What a --category value moves: these Setup categories, and the History or not."""

    setup: frozenset[str]
    history: bool


def wanted(category: str | None) -> Wanted:
    chosen = subset(category, CATEGORIES, "category")
    every = frozenset(SETUP_CATEGORIES)
    return Wanted(every if chosen is None else chosen & every,
                  chosen is None or HISTORY in chosen)


def effective_adapters(cfg: Config, home: Path) -> dict[str, Adapter]:
    """The Adapters this machine carries from: the registry less its excludes, plus `carry`."""
    filtered, unmatched = apply_excludes(ADAPTERS, cfg.excludes)
    for pattern in unmatched:
        print(f"note: exclude pattern {pattern!r} matched nothing")
    user = config.user_adapter(cfg, home)
    if user.items:
        filtered[user.key] = user
    return filtered


def open_destination(home: Path) -> tuple[Config, Destination]:
    cfg = config.load(home)
    if not cfg.destination:
        raise SystemExit("no Destination configured - run `carryon init --dest SPEC` first")
    return cfg, destinations.from_spec(cfg.destination, home)


def require_master(home: Path, *, for_push: bool = False) -> bytes:
    master = keyring.fetch_master(home=home)
    if master is not None:
        return master
    cure = ("this machine holds no master key - run `carryon init`, or `carryon init --join "
            "CODE --dest SPEC` with a code from `carryon pair` on an already-paired machine, or "
            "`carryon init --recover` with your recovery key if no paired machine is left")
    if for_push:
        cure += (". For an unencrypted copy of this Setup instead, run `carryon capture --out "
                 "DIR --apply`")
    raise SystemExit(cure)


def machine_name(given: str | None, fallback: str | None = None) -> str:
    machine = given or fallback or Config.default().machine
    why = machine_name_refusal(machine)
    if why is not None:
        raise SystemExit(f"machine name {printable(machine)!r}: {why}."
                         + ("" if given else " That is this machine's hostname; name it "
                            "explicitly with `carryon init --machine NAME`."))
    return machine


def parse_maps(pairs: Sequence[str] | None) -> tuple[tuple[str, str], ...]:
    why = rekey.map_refusal(pairs)
    if why is not None:
        raise SystemExit(why)
    return tuple((old, new) for old, _, new in (raw.partition("=") for raw in pairs or ()))


def backup_root(home: Path) -> Path:
    """Where this pull backs up what it replaces: a name no pull has used (ADR-0002)."""
    return fs.state_dir(home) / "backups" / f"{utc_now()}-{crypto.new_stamp()}"


def named(header: str, items: list[str], noun: str, plural: str | None = None,
          indent: str = "    ") -> list[str]:
    """A counted header and its items, or nothing when there are none."""
    if not items:
        return []
    return [header.format(n=counted(len(items), noun, plural)), *(indent + i for i in items)]
