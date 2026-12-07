"""`carryon pull` lays the Archive down here, and `carryon sync` pulls and then pushes.

A pull never deletes and never overwrites a file it did not write without backing it up first
(ADR-0002). Exit 0 when everything landed; 2 (1 on a dry run) when something needs a person: a
Setup refused, a Session diverged, or an object or Index entry that would not open.
"""

import argparse
import contextlib
from dataclasses import dataclass
from pathlib import Path

from carryon import archive, discovery, history_legs, setup, setup_legs
from carryon import state as states
from carryon.model import Adapter, is_list
from carryon.text import counted, printable

from . import common, push


@dataclass(frozen=True)
class Asked:
    apply: bool
    force: bool
    verbose: bool
    in_sync: bool
    category: str | None
    maps: tuple[tuple[str, str], ...]

    @classmethod
    def of(cls, args: argparse.Namespace) -> "Asked":
        maps: object = getattr(args, "map", None)
        return cls(common.flag(args, "apply"), common.flag(args, "force"),
                   common.flag(args, "verbose"), common.flag(args, "in_sync"),
                   common.text(args, "category"),
                   common.parse_maps([str(m) for m in maps] if is_list(maps) else None))


@dataclass
class _Landed:
    history: history_legs.Pulled | None
    found: discovery.Found | None
    backups: Path
    unreadable: list[tuple[str, str]]  # Index entries this pull wanted and could not read


def run(args: argparse.Namespace, home: Path) -> int:
    asked = Asked.of(args)
    with contextlib.ExitStack() as held:
        return _pull(asked, Path(home), held)


def _pull(asked: Asked, home: Path, held: contextlib.ExitStack) -> int:
    wanted = common.wanted(asked.category)
    cfg, dest = common.open_destination(home)
    master = common.require_master(home)
    index = archive.load_index(dest, master)
    st = held.enter_context(states.held(home, cfg.destination, keep=asked.apply))
    states.refuse_removed(st, index, "pull")
    print(f"Pulling from {dest.describe()}\n" if asked.apply
          else f"Dry run: would pull from {dest.describe()}\n")
    states.warn_rolled_back(st, index)
    rolled_back = states.rollback_note(st, index)
    if asked.apply:
        st.see(index.revision)
    leg = history_legs.Leg(dest, master, index, home, asked.apply)
    effective = common.effective_adapters(cfg, home)
    landed = _history(leg, st, effective, asked, wanted=wanted)
    choice = setup.Choice(effective, wanted.setup, in_sync=asked.in_sync, verbose=asked.verbose)
    pulled = setup_legs.pull(leg, setup_legs.Pulling(
        choice, None if rolled_back is None else str(st.path), asked.maps, asked.force,
        landed.backups))
    if pulled.restored:
        st.setup_mark = pulled.mark
    print("\n".join([*pulled.lines, *_lines(landed, asked)]))
    flagged = (pulled.denied or bool(landed.unreadable)
               or (landed.history is not None
                   and (bool(landed.history.unopenable) or any(landed.history.diverged.values()))))
    return (2 if asked.apply else 1) if flagged else 0


def _history(leg: history_legs.Leg, st: states.State, effective: dict[str, Adapter],
             asked: Asked, *, wanted: common.Wanted) -> _Landed:
    """The History leg, when it is wanted, and what the State learns from it."""
    backups = common.backup_root(leg.home)
    unreadable = [(str(r.key), r.why) for r in leg.index.refused
                  if (wanted.history if r.catalogue in {"sessions", "projects"}
                      else bool(wanted.setup))]
    landed = _Landed(None, None, backups, unreadable)
    if not wanted.history:
        return landed
    landed.found = discovery.discover(leg.home, list(effective.values()))
    landed.history = pulled = history_legs.pull(leg, history_legs.Pulling(
        landed.found, effective, st.bases, backups, asked.maps))
    if asked.verbose and pulled.lines:
        print("\n".join(pulled.lines))
    if asked.apply:
        st.bases.update(pulled.unchanged)
        for kept, learnt in ((st.bases, pulled.agreed), (st.filed, pulled.filed)):
            for cwd, members in learnt.items():
                if members:
                    kept.setdefault(cwd, {}).update(members)
    return landed


def _lines(landed: _Landed, asked: Asked) -> list[str]:
    lines: list[str] = []
    pulled = landed.history
    if pulled is not None and landed.found is not None:
        lines += history_legs.pull_lines(pulled, landed.found,
                                         "pulled" if asked.apply else "to pull", landed.backups)
    unopenable = pulled.unopenable if pulled is not None else []
    unfinished = unopenable + landed.unreadable
    held_back = {label for label, _ in unfinished}
    lines += common.named("{n} not restored:", [
        f"{printable(label)}: {printable(why)}"
        for label, why in (pulled.unrestorable if pulled is not None else []) + landed.unreadable
        if label not in held_back], "Session or project", "Sessions or projects", indent="  ")
    if unfinished:
        parts = ([f"{counted(len(unopenable), 'object')} in the Archive couldn't be opened"]
                 if unopenable else [])
        if landed.unreadable:
            parts.append(f"{counted(len(landed.unreadable), 'Index entry', 'Index entries')} "
                         "couldn't be read")
        lines.append(f"{' and '.join(parts)} - push again from a machine that still has them:")
        lines += [f"  {printable(label)}: {printable(why)}" for label, why in unfinished]
    if not asked.apply:
        lines.append("\nDry run - add --apply to pull")
    return lines


def sync(args: argparse.Namespace, home: Path) -> int:
    """Pull, then push: by default the History only, since a Setup moves when it is asked to."""
    apply, verbose = common.flag(args, "apply"), common.flag(args, "verbose")
    category = common.text(args, "category")
    category = "history" if category is None else category
    moves_setup = bool(common.wanted(category).setup)
    pulled = run(argparse.Namespace(apply=apply, category=category, map=[], force=False,
                                    verbose=verbose, in_sync=True), home)
    if not apply:
        print("\nsync dry run: the real pull lands first and can replace Setup files, so the "
              "real push may differ from the plan below.\n" if moves_setup else
              "\nsync dry run: the real pull lands first, so the real push can only carry more "
              "than the plan below.\n")
    pushed = push.run(argparse.Namespace(apply=apply, category=category, agent=None,
                                         verbose=verbose, in_sync=True), home)
    return max(pulled, pushed)
