"""What a Destination serves as a Setup, turned into something either leg can
act on.

A `setups/<machine>.tar.enc` key is a claim, not a fact, and ADR-0014 moved
which part of it is the claim. The BYTES are now a fact: a Setup opens under
the master key or it does not, so nobody without the key can author one and
there is no plaintext tree left to edit a file inside. What stays a claim is
everything that is not inside the seal - the NAME, which an attacker chooses
freely because a key is where it is read from and a listing is how the user
learns a machine exists at all, and the fact of being CURRENT, which no seal
can carry: a versioned Destination keeps every sealed Setup ever pushed and
all of them open. So a name is still input, refused one thing at a time
(ADR-0009) while the run carries on, and what answers the second question is
the Index's stamp rather than any timestamp a Destination serves.

The one field an attacker cannot forge is still whether the encrypted Index
vouches for a name, which is what _choose_setup_source requires before it
weighs the timestamp.

A stored MANIFEST is read by manifest.parse, the one reader both legs use.

A leaf: archive for where a Setup sits, config for what a machine may be
called, and the Destination base for printing an untrusted name.
"""

from __future__ import annotations

from . import archive
from .text import printable
from .model import machine_name_refusal

# What a sealed Setup's key ends with, so a listing can be split back into a
# machine name. Spelled once here rather than re-derived beside each use: it is
# the same string `archive.setup_key` builds, and two spellings of one suffix
# is how a machine called 'x.tar' would come back as 'x'.
SEALED_SUFFIX = ".tar.enc"


def _machine_name_refusal(machine: str):
    """Why this stored Setup cannot name a machine, or None.

    Every name here comes out of the Destination's own listing, which makes it
    input: it is only a machine as far as this machine can act on it. A name
    carryon cannot put back into a key - a backslash, a '..', a NUL, all of
    them legal on some filesystem - is one parse_key refuses, and left to
    the next read it would surface as a ValueError aborting a pull that had
    already written a History to $HOME.

    A directory under setups/ is a pre-ADR-0014 Setup, and the caller
    answers that case, not this function.

    The shape half is `model.machine_name_refusal` rather than a second
    spelling here, and the round that discovered why is the reason it moved:
    the CLI enumeration recorded THIS function as the door `--machine` goes
    through, and this function has one caller, on the pull leg, over names
    that never came from an argument. So the same rule now answers on the way
    in and on the way back, and what stays here is the half that is only true
    of a listing - a name with nothing stored under it.
    """
    if not machine:
        return "the Archive holds a Setup key with no machine name in it"
    return machine_name_refusal(machine)


def _vouched_machines(index, machines) -> dict:
    """{machine in the Archive: the Index name that vouches for it}. A case-folding filesystem
    can hand a Setup back under another case, so a sole case-insensitive match vouches too."""
    vouched = {m: m for m in machines if m in index.setups}
    for name in index.setups:
        if name in machines:
            continue
        renamed = [m for m in machines
                   if m.casefold() == name.casefold() and m not in vouched]
        if len(renamed) == 1:
            vouched[renamed[0]] = name
    return vouched


def _setup_catalogue(dest, index) -> tuple:
    """({machine: its Index entry, or None when none vouches for it}, [(machine, why refused)])."""
    machines = {key[len(archive.SETUPS_PREFIX):-len(SEALED_SUFFIX)]
                for key in dest.list(archive.SETUPS_PREFIX)
                if key.endswith(SEALED_SUFFIX)}
    vouched = _vouched_machines(index, machines)
    setups, refused = {}, []
    for machine in sorted(machines):
        why = _machine_name_refusal(machine)
        if why is not None:
            refused.append((machine, why))
        else:
            setups[machine] = index.setups.get(vouched.get(machine))
    return setups, refused


def _index_setup_names(index) -> list:
    return sorted(index.setups)


def _choose_setup_source(setups: dict) -> tuple:
    """(the vouched machine pushed last, or None; the machines left unrestored)."""
    candidates = {m: e for m, e in setups.items() if e is not None}
    if candidates:
        source = max(candidates, key=lambda m: candidates[m].pushed_at)
        return source, sorted(set(setups) - set(candidates))
    return None, sorted(setups)


_PUSH_AGAIN = (" Push a Setup from a machine with the master key, then pull "
               "again.")


def _no_setup_source_note(setups: dict, index_names, index_absent=True) -> str:
    """Why this pull restores no Setup, for the report.

    Three different situations reach it and they call for different sentences:
    an Index that exists and records no Setup push, which is a key holder
    saying nothing here is vouched for; one where the Index names Setups the
    Archive holds no object for, which is what a deletion looks like from
    here; and no Index at all, where nothing says whether any Setup is
    current.

    A name under setups/ costs an attacker nothing, but the bytes at it will
    not open unless a key holder wrote them, so each sentence says where the
    verdict comes from: the Index, or its absence."""
    held = ", ".join(printable(m) for m in sorted(setups))
    if not index_names and not index_absent:
        # The Index is sealed and a keyed push records itself (ADR-0014),
        # so a name under setups/ no push accounts for was put there.
        return (
            f"Setup: not restored - the Archive holds Setups for {held}, but "
            "the Index records no Setup push, so none of them is vouched "
            f"for.{_PUSH_AGAIN}")
    if index_names:
        missing = ", ".join(printable(m) for m in index_names)
        # What those objects being deleted, and a name nobody vouches for
        # left in their place, looks like from here.
        return (
            f"Setup: not restored - the Index records Setup pushes for "
            f"{missing}, but the Archive holds none of them, only {held}, "
            f"which no master key holder pushed.{_PUSH_AGAIN}")
    # Only a machine with no record of an Index here gets this far:
    # _refuse_on_index_removal stops the pull before the Setup leg on any
    # machine that has read one. So saying so is a fact, not a guess, and it
    # is the fact that would otherwise have settled the case.
    some, which = (("a Setup", "whether it is current") if len(setups) == 1
                   else ("Setups", "which of them is current"))
    # The seal says who wrote a Setup and never when, and a keyed push always
    # writes the Index (ADR-0014): a Setup with no Index most likely lost it.
    return (
        f"Setup: not restored - the Archive holds {some} for {held} but no "
        "Index, and this machine has never read one there, so nothing says "
        f"{which}.{_PUSH_AGAIN}")
