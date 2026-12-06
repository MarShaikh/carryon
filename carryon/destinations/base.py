"""What every Destination is: a flat store of blobs under '/'-separated keys (CONTEXT.md).

Everything a Destination serves is input (ADR-0009). An object it offers is taken, or refused
by name through `report_skipped`, whose line is escaped so a planted name cannot write its own.
"""

import builtins
from collections.abc import Iterable
from typing import NewType, Protocol

from carryon.text import printable

Key = NewType("Key", str)


def parse_key(text: str) -> Key:
    """A key no syscall or remote can misread, or ValueError."""
    broken = (not text or "\\" in text or "\x00" in text
              or any(part in ("", "..") for part in text.split("/")))
    try:
        _ = text.encode()
    except UnicodeEncodeError:
        broken = True
    if broken:
        raise ValueError(f"bad Destination key: {text!r}")
    return Key(text)


class Destination(Protocol):
    def describe(self) -> str: ...

    def read(self, key: str) -> bytes | None:
        """The object's bytes; None when absent or refused (a refusal is reported)."""
        ...

    def write(self, key: str, data: bytes) -> None:
        """Store the object, or SystemExit saying why it did not land."""
        ...

    def delete(self, key: str) -> bool:
        """Whether the object is gone afterwards."""
        ...

    def list(self, prefix: str = "") -> builtins.list[Key]: ...


def report_skipped(source: str, name: str, why: str) -> None:
    print(f"  !! {source}: skipping '{printable(name)}' - {why}")


def usable_keys(names: Iterable[str], source: str, prefix: str) -> list[Key]:
    """The names that are keys under `prefix`, sorted; any that is not a key is reported."""
    keys: list[Key] = []
    for name in names:
        try:
            key = parse_key(name)
        except ValueError:
            report_skipped(source, name, "not a usable Archive key")
            continue
        if key.startswith(prefix):
            keys.append(key)
    return sorted(keys)
