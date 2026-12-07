"""`carryon push`: seal this machine's Setup and History into the Archive.

One lock and one Index read-modify-seal for the whole command (ADR-0019): the Setup leg and the
History leg both write objects, then the Index records them, then the State notes the revision.
"""

import argparse
import contextlib
from dataclasses import dataclass
from pathlib import Path

from carryon import archive, crypto, discovery, entries, history_legs, lock, setup, setup_legs
from carryon import state as states
from carryon.commands import common
from carryon.history import Digests
from carryon.text import counted, printable


@dataclass(frozen=True)
class Asked:
    apply: bool
    verbose: bool
    in_sync: bool
    agent: str | None
    category: str | None

    @classmethod
    def of(cls, args: argparse.Namespace) -> "Asked":
        return cls(common.flag(args, "apply"), common.flag(args, "verbose"),
                   common.flag(args, "in_sync"), common.text(args, "agent"),
                   common.text(args, "category"))


@dataclass
class _Sent:
    setup: setup_legs.Pushed
    history: history_legs.Pushed | None
    found: discovery.Found | None
    stamp: tuple[str, str]  # (when, the stamp the Setup and its Index entry share)


def run(args: argparse.Namespace, home: Path) -> int:
    with contextlib.ExitStack() as held:
        return _push(Asked.of(args), Path(home), held)


def _push(asked: Asked, home: Path, held: contextlib.ExitStack) -> int:
    cfg, dest = common.open_destination(home)
    effective = common.effective_adapters(cfg, home)
    agents = common.subset(asked.agent, effective, "agent")
    wanted = common.wanted(asked.category)
    master = common.require_master(home, for_push=True)
    if asked.apply:
        held.enter_context(lock.archive_lock(home))
    print(f"Pushing to {dest.describe()}\n" if asked.apply
          else f"Dry run: would push to {dest.describe()}\n")
    index = archive.load_index(dest, master)
    st = held.enter_context(states.held(home, cfg.destination, keep=asked.apply))
    _check(st, index, apply=asked.apply)
    leg = history_legs.Leg(dest, master, index, home, asked.apply)
    choice = setup.Choice(effective, wanted.setup, agents, verbose=asked.verbose,
                          in_sync=asked.in_sync)
    sent = _send(leg, choice, cfg.machine, st.bases if wanted.history else None)
    _record(leg, st, sent, cfg.machine)
    _report(sent, index, asked)
    return sent.setup.code


def _check(st: states.State, index: archive.Index, *, apply: bool) -> None:
    """An Archive removed or rolled back since this machine last saw it refuses --apply."""
    if apply:
        states.refuse_removed(st, index, "push")
        states.refuse_rolled_back(st, index)
        st.see(index.revision)
        return
    note = states.removal_note(st, index) or states.rollback_note(st, index)
    if note:
        print(f"warning: {note}\n--apply will refuse until that is sorted out.\n")


def _send(leg: history_legs.Leg, choice: setup.Choice, machine: str,
          bases: dict[str, Digests] | None) -> _Sent:
    """Both legs; `bases` is None when the History is not wanted."""
    stamp = (common.utc_now(), crypto.new_stamp())
    pushed = setup_legs.push(leg, choice, machine, stamp)
    if bases is None:
        return _Sent(pushed, None, None, stamp)
    found = discovery.discover(leg.home, [adapter for key, adapter in choice.adapters.items()
                                          if choice.agents is None or key in choice.agents])
    return _Sent(pushed, history_legs.push(leg, found, bases, machine, stamp[0]), found, stamp)


def _record(leg: history_legs.Leg, st: states.State, sent: _Sent, machine: str) -> None:
    """The Index sealed once, if anything changed; the State told what this push agreed on."""
    now, stamp = sent.stamp
    changed = sent.history is not None and sent.history.changed
    if sent.setup.pushed:
        leg.index.setups[machine] = entries.SetupEntry(now, stamp)
        changed = True
    if leg.apply and changed:
        archive.save_index(leg.dest, leg.master, leg.index)
        st.see(leg.index.revision)
    if sent.setup.pushed:  # only once the Index that vouches for the stamp is sealed
        st.setup_mark = (None if sent.setup.digest is None
                         else states.SetupMark(stamp, sent.setup.digest))
    if leg.apply and sent.history is not None:
        st.bases.update(sent.history.agreed)


def _report(sent: _Sent, index: archive.Index, asked: Asked) -> None:
    verb = "pushed" if asked.apply else "to push"
    lines = list(sent.setup.lines)
    if sent.history is not None and sent.found is not None:
        lines += history_legs.push_lines(sent.history, verb, verbose=asked.verbose)
        lines += history_legs.found_lines(sent.found, verbose=asked.verbose)
    if index.refused:
        lines.append(f"{counted(len(index.refused), 'entry', 'entries')} in the Archive's Index "
                     "couldn't be read - carried through unchanged:")
        lines += [f"  {printable(str(r.key))}: {printable(r.why)}" for r in index.refused]
    if not asked.apply:
        lines.append("\nDry run - add --apply to push")
    if lines:
        print("\n".join(lines))
