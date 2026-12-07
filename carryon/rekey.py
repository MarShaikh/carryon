"""Re-keying: the path rewriting that makes an Archive machine-neutral.

A Transcript records absolute paths, so a History restored elsewhere refers to directories that
do not exist and will not resume. Per ADR-0006 the rewrite happens once, at push - every
spelling of the home inside a JSON string value becomes '~' - and each pull expands '~' against
its own home, then applies each --map pair. Keys are never touched, and matching never folds
case.

The one non-obvious decision: a line that needs no rewrite (or does not parse) passes through
byte-identical, and only changed lines are re-serialised. The History compares Transcript bytes
prefix-wise; re-serialising every line would make each machine's copy of the same Session look
divergent.
"""

import json
import pathlib
import re
import unicodedata
from collections.abc import Callable, Iterable, Sequence

from carryon.model import is_list, is_object

TILDE = "~"
Maps = tuple[tuple[str, str], ...]
_NON_ALNUM = re.compile(r"[^A-Za-z0-9]")


def map_refusal(pairs: Sequence[str] | None) -> str | None:
    """Why the --map OLD=NEW pairs cannot be used, or None."""
    maps: list[tuple[str, str]] = []
    for raw in pairs or ():
        old, sep, new = raw.partition("=")
        why = (f"--map {raw!r}: expected OLD=NEW" if not sep else
               f"--map {raw!r}: OLD and NEW must be non-empty" if not old or not new else
               _side_refusal(raw, old, new))
        if why is not None:
            return why
        maps.append((old, new))
    chains = [(first, new, old) for i, (first, new) in enumerate(maps)
              for j, (old, _) in enumerate(maps) if i != j and old in new]
    if not chains:
        return None
    first, new, old = chains[0]
    return (f"--map: {first!r} maps onto {new!r}, which {old!r} then rewrites again. Each pair "
            "is applied to what the pair before it produced, so a chain moves paths somewhere "
            "neither pair names and a swap cancels itself out. Do it in one pass, or in two "
            "pulls.")


def _side_refusal(raw: str, old: str, new: str) -> str | None:
    for side, value in (("OLD", old), ("NEW", new)):
        if not pathlib.Path(value).is_absolute() or not value.strip("/"):
            return (f"--map {raw!r}: {side} is not an absolute path naming a directory. A --map "
                    "moves a path the Archive recorded outside $HOME to where it lives here, and "
                    "the match is a plain substring over every value in every Transcript - so "
                    "anything shorter than a path rewrites prose, and '/' is inside every path "
                    "there is. Nothing expands a '~' here either; spell the directory out.")
    return None


def home_forms(home: str | pathlib.Path) -> list[str]:
    """Every spelling of the home - as given, resolved, NFC and NFD - longest first, so no
    shorter spelling rewrites part of a longer one."""
    try:
        resolved: str | pathlib.Path = pathlib.Path(home).resolve()
    except (OSError, RuntimeError, ValueError):
        resolved = home
    texts = [str(base).rstrip("/") for base in (home, resolved)]
    forms = {form for text in texts
             for form in (text, unicodedata.normalize("NFC", text),
                          unicodedata.normalize("NFD", text)) if form}
    return sorted(forms, key=lambda form: (-len(form), form))


def _canon(value: str, forms: Iterable[str]) -> str:
    for form in forms:
        value = value.replace(form, TILDE)
    return value


def _mapped(text: str, maps: Maps) -> str:
    for old, new in sorted(maps, key=lambda pair: len(pair[0]), reverse=True):
        text = text.replace(old, new)
    return text


def _expand(text: str, home: str | pathlib.Path, maps: Maps) -> str:
    """'~/' expanded and the maps applied. A bare '~' is left: in prose it means 'about'."""
    return _mapped(text.replace(TILDE + "/", str(home).rstrip("/") + "/"), maps)


def _jsonl(text: str, rewrite: Callable[[str], str]) -> str:
    return "\n".join(_jsonl_line(line, rewrite) for line in text.split("\n"))


def _jsonl_line(line: str, rewrite: Callable[[str], str]) -> str:
    """The line with every string value rewritten; unchanged, or unparsed, it is kept as is."""
    changed = False

    def walk(node: object) -> object:
        nonlocal changed
        if isinstance(node, str):
            new = rewrite(node)
            changed = changed or new != node
            return new
        if is_object(node):
            return {key: walk(value) for key, value in node.items()}
        return [walk(value) for value in node] if is_list(node) else node
    try:
        out = walk(json.loads(line))
    except (ValueError, RecursionError):
        return line
    return json.dumps(out, ensure_ascii=False, separators=(",", ":")) if changed else line


def _rekeyed(data: bytes, rewrite: Callable[[str], str]) -> bytes:
    """`data` rewritten as UTF-8 text; bytes that are not UTF-8 are carried unchanged.

    A JSON string may hold a lone surrogate ('\\ud83d' on disk, an emoji cut mid-pair), which
    no strict encoder takes back: it is written as the escape it arrived as."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return data
    return rewrite(text).encode("utf-8", "backslashreplace")


def canonical(rel: str, data: bytes, home: str | pathlib.Path) -> bytes:
    """A file in the Archive's form: every spelling of the home becomes '~'."""
    forms = home_forms(home)
    if rel.endswith(".jsonl"):
        return _rekeyed(data, lambda text: _jsonl(text, lambda value: _canon(value, forms)))
    return _rekeyed(data, lambda text: _canon(text, forms))


def expanded(rel: str, data: bytes, home: str | pathlib.Path, maps: Maps = ()) -> bytes:
    """The inverse of canonical, against this home and the --map pairs."""
    if rel.endswith(".jsonl"):
        return _rekeyed(data, lambda text: _jsonl(
            text, lambda value: expand_path(value, home, maps)))
    return expanded_text(data, home, maps)


def expanded_text(data: bytes, home: str | pathlib.Path, maps: Maps = ()) -> bytes:
    """A Setup file's inverse of canon_path: '~/' expanded as text, then each --map pair."""
    return _rekeyed(data, lambda text: _expand(text, home, maps))


def canon_path(value: str, home: str | pathlib.Path) -> str:
    """One path, or one text, in the Archive's form."""
    return _canon(value, home_forms(home))


def expand_path(value: str, home: str | pathlib.Path, maps: Maps = ()) -> str:
    """One path back on this home: a value that is just '~' is the home itself."""
    if value == TILDE:
        return _mapped(str(home).rstrip("/"), maps)
    return _expand(value, home, maps)


def encode_project_dir(cwd: str) -> str:
    """The directory name Claude Code keeps a working directory's Sessions under."""
    return _NON_ALNUM.sub("-", cwd)
