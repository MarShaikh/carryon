"""The Setup mark: which Setup this machine last sealed or laid down, and what
it held (ADR-0015, CONTEXT.md **Setup mark**).

Stored in state.json by `state.State.setup_mark`, beside the High-water mark
and the Bases, because it records what this machine has seen. The Archive cannot hold it: the Index's entry for a
Setup carries a random stamp rather than a digest, so nothing there says
whether a Setup changed, and a pull restores the newest Setup any vouched
machine pushed, so a Setup can be behind as well as ahead.

One record per Destination in state.json, `{"stamp", "digest"}`. A command
that moves part of a Setup clears it rather than guessing, because a digest of
the whole that describes only half of what the Archive holds is a status that
lies. Never a gate: a mark that will not read is absent, and one that will not
write is a warning, as the High-water mark is.
"""

from __future__ import annotations

import pathlib

from . import capture
from .model import SETUP_CATEGORIES
from .state import SetupMark

# A digest no capture produces. Recorded by a pull whose Setup did not land
# whole - a write refused, one left to its external owner, or something here
# the laid-down Setup never held - so the stamp still says which Setup this
# machine has seen, and `status` still says this machine's Setup differs.
UNSETTLED = ""


def whole(setup_categories, want_agents=None) -> bool:
    """Whether a command moved this machine's whole Setup, which is the only
    move a mark may describe."""
    return set(setup_categories) == set(SETUP_CATEGORIES) and not want_agents


def capture_here(home, effective) -> tuple:
    """(digest, landing paths) for this machine's whole Setup as it stands,
    or (None, ()) when a capture of it would refuse. A dry, silent
    capture: the caller is a pull that has already reported, or a `status`
    whose output is its own."""
    # Imported here, as resolve does: sync imports this module.
    from .sync import _swapped_registry
    seen = {}
    home = pathlib.Path(home)
    with _swapped_registry(effective):
        if capture.state_reads(None, set(SETUP_CATEGORIES), home):
            return None, ()
        capture.collect(home / ".carryon" / "staging" / "status", True,
                        None, None, home, digest_into=seen)
    if "digest" not in seen:
        return None, ()
    return seen["digest"], frozenset(seen["paths"])


def digest_here(home, effective):
    return capture_here(home, effective)[0]


def settled(stamp: object, digest: object) -> SetupMark | None:
    """The mark a command leaves: none unless it knows both halves."""
    if isinstance(stamp, str) and isinstance(digest, str):
        return SetupMark(stamp, digest)
    return None
