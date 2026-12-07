"""MANIFEST.json: what a Setup holds, and where each item came from and goes back to.

One parser at the boundary (docs/simplify-plan.md, abstraction 3); code after it trusts the types.
The JSON shape is the one every carryon has written, so a Setup pushed by 0.2.x still reads.
"""

import dataclasses
import json
import re
from collections.abc import Collection, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final, Literal, TypeAlias

from carryon import rekey
from carryon.model import SETUP_CATEGORIES, Excluded, SetupCategory, is_list, is_object

Kind: TypeAlias = Literal["file", "tree", "json-strip", "skills"]
KINDS: Final[tuple[Kind, ...]] = ("file", "tree", "json-strip", "skills")
SCOPE: Final = "A Setup: config + capability + knowledge. History travels separately, encrypted."
WITHHELD: Final = "(withheld: a path on the machine this Setup came from)"
_ABSOLUTE: Final = re.compile(r"^(?:/|\\\\|[A-Za-z]:[\\/])")


@dataclass(frozen=True)
class Record:
    """One carried item: `src` under $HOME, `dst` inside the Setup."""
    src: str
    dst: str
    kind: Kind
    category: SetupCategory
    note: str
    stripped_keys: tuple[str, ...] = ()            # json-strip
    carried: tuple[str, ...] = ()                  # skills: real directories, copied
    re_resolvable: tuple[str, ...] = ()            # skills: links into the shared store
    external: tuple[tuple[str, str], ...] = ()     # skills: (name, where the link points)


@dataclass(frozen=True)
class Agent:
    name: str
    verified_against: str
    platforms: tuple[str, ...] = ()
    items: tuple[Record, ...] = ()
    absent: tuple[str, ...] = ()
    layout_drift: tuple[str, ...] = ()
    excluded: tuple[Excluded, ...] = ()


@dataclass(frozen=True)
class Manifest:
    version: str
    captured_at: str
    source_home: str
    categories: tuple[str, ...]
    agents: dict[str, Agent] = field(default_factory=dict[str, Agent])


# --- writing -----------------------------------------------------------------


def record_json(r: Record) -> dict[str, object]:
    out: dict[str, object] = {"src": r.src, "dst": r.dst, "kind": r.kind,
                              "category": r.category, "note": r.note}
    if r.kind == "json-strip":
        out["stripped_keys"] = list(r.stripped_keys)
    if r.kind == "skills":
        out.update(carried=list(r.carried), re_resolvable=list(r.re_resolvable),
                   external=dict(r.external))
    return out


def _agent_json(a: Agent) -> dict[str, object]:
    return {"name": a.name, "verified_against": a.verified_against,
            "platforms": list(a.platforms), "items": [record_json(r) for r in a.items],
            "absent": list(a.absent), "layout_drift": list(a.layout_drift),
            "excluded": [{"path": e.path, "what": e.what, "why": e.why} for e in a.excluded]}


def to_json(m: Manifest) -> dict[str, object]:
    return {"tool": "carryon", "version": m.version, "captured_at": m.captured_at,
            "source_home": m.source_home, "categories": list(m.categories), "scope": SCOPE,
            "agents": {key: _agent_json(a) for key, a in m.agents.items()}}


def dumps(m: Manifest) -> bytes:
    return json.dumps(to_json(m), indent=2).encode()


# --- reading -----------------------------------------------------------------


class _BadError(Exception):
    """A MANIFEST field that is not what carryon writes."""


def _str(obj: Mapping[str, object], key: str, default: str | None = None) -> str:
    value = obj.get(key, default)
    if not isinstance(value, str):
        raise _BadError(f"its {key!r} is not a string")
    return value


def _strs(obj: Mapping[str, object], key: str) -> tuple[str, ...]:
    value = obj.get(key, [])
    if not is_list(value) or not all(isinstance(v, str) for v in value):
        raise _BadError(f"its {key!r} is not a list of strings")
    return tuple(str(v) for v in value)


def _external(obj: Mapping[str, object]) -> tuple[tuple[str, str], ...]:
    value = obj.get("external", {})
    if not is_object(value) or not all(isinstance(v, str) for v in value.values()):
        raise _BadError("its 'external' is not an object of strings")
    return tuple((k, str(v)) for k, v in value.items())


def _record(raw: object) -> Record:
    if not is_object(raw):
        raise _BadError("an item is not an object")
    kind, category = raw.get("kind"), raw.get("category")
    if kind not in KINDS:
        raise _BadError(f"an item's kind {kind!r} is not one carryon writes")
    if category not in SETUP_CATEGORIES:
        raise _BadError(f"an item's category {category!r} is not a Setup category")
    known: Kind = next(k for k in KINDS if k == kind)
    # Only the fields carryon writes for this kind, so what reads back writes back the same.
    stripped = _strs(raw, "stripped_keys") if known == "json-strip" else ()
    skills = known == "skills"
    return Record(_str(raw, "src"), _str(raw, "dst"), known,
                  next(c for c in SETUP_CATEGORIES if c == category), _str(raw, "note", ""),
                  stripped, _strs(raw, "carried") if skills else (),
                  _strs(raw, "re_resolvable") if skills else (),
                  _external(raw) if skills else ())


def _excluded(raw: object) -> Excluded:
    if not is_object(raw):
        raise _BadError("an 'excluded' entry is not an object")
    return Excluded(_str(raw, "path"), _str(raw, "what"), _str(raw, "why"))


def _agent(raw: object) -> Agent:
    if not is_object(raw):
        raise _BadError("an agent's entry is not an object")
    items, excluded = raw.get("items", []), raw.get("excluded", [])
    if not is_list(items) or not is_list(excluded):
        raise _BadError("an agent's 'items' or 'excluded' is not a list")
    return Agent(_str(raw, "name", ""), _str(raw, "verified_against", ""),
                 _strs(raw, "platforms"), tuple(_record(i) for i in items),
                 _strs(raw, "absent"), _strs(raw, "layout_drift"),
                 tuple(_excluded(e) for e in excluded))


def parse(raw: bytes) -> Manifest | str:
    """The Manifest in `raw`, or why it is not one carryon can use."""
    try:
        loaded: object = json.loads(raw.decode())
    except (ValueError, RecursionError) as exc:
        return f"MANIFEST.json will not parse ({exc})"
    try:
        return _manifest(loaded)
    except _BadError as exc:
        return f"MANIFEST.json is not one carryon wrote: {exc}"


def _manifest(loaded: object) -> Manifest:
    if not is_object(loaded) or not is_object(agents := loaded.get("agents")):
        raise _BadError("it holds no 'agents' object")
    return Manifest(_str(loaded, "version", ""), _str(loaded, "captured_at", ""),
                    _str(loaded, "source_home", ""), _strs(loaded, "categories"),
                    {key: _agent(a) for key, a in agents.items()})


def read(files: Mapping[str, bytes]) -> Manifest | str:
    """The Manifest among a Setup's files, or why there is none carryon can use."""
    raw = files.get("MANIFEST.json")
    return "MANIFEST.json is missing" if raw is None else parse(raw)


# --- changing one ------------------------------------------------------------


def merged(stored: Manifest, fresh: Manifest, pushed: Collection[str]) -> Manifest:
    """A partial push: `fresh`'s items replace the stored ones in the categories it carried."""
    agents = dict(stored.agents)
    for key, agent in fresh.agents.items():
        kept = tuple(r for r in agents[key].items if r.category not in pushed) \
            if key in agents else ()
        agents[key] = dataclasses.replace(agent, items=kept + agent.items)
    categories = tuple(sorted({*stored.categories, *fresh.categories}))
    return dataclasses.replace(fresh, categories=categories, agents=agents)


def _neutral(value: object, home: Path, withheld: list[str]) -> object:
    if is_object(value):
        return {k: _neutral(v, home, withheld) for k, v in value.items()}
    if is_list(value):
        return [_neutral(v, home, withheld) for v in value]
    return _neutral_str(value, home, withheld) if isinstance(value, str) else value


def _neutral_str(value: str, home: Path, withheld: list[str]) -> str:
    new = rekey.canon_path(value, home)
    if _ABSOLUTE.match(new):
        withheld.append(new)
        return WITHHELD
    return new


def neutral(m: Manifest, home: Path) -> tuple[Manifest, int]:
    """`m` with this home spelled '~' and every other absolute path withheld (ADR-0006)."""
    withheld: list[str] = []
    out = parse(json.dumps(_neutral(to_json(m), home, withheld)).encode())
    if isinstance(out, str):  # the walk only rewrites strings to strings
        raise TypeError(out)
    return out, len(withheld)
