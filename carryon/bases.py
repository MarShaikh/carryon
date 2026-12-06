"""The Base - the version of a per-project memory file this machine and the
Archive last agreed on (ADR-0002, amendment of 2026-10-17).

The prefix rule assumes a file only grows, and memory does not: an agent
rewrites a line of MEMORY.md in place as often as it adds one. The Base is what
tells that edit apart from a divergence. If only one side has moved off it,
that side wins, on push and on pull alike. Only when both have moved is it a
divergence, and then the prefix rule runs as it always did.

Kept in ~/.carryon/state.json by `state.State.bases`, beside the High-water
mark and for the same reason: it records what this machine has seen, which no
Destination can author.

The one non-obvious thing: a missing Base can only make carryon more cautious,
never less. So, like the mark, the store is never a gate. A state.json that will
not read means no Bases for that command, said once, and the prefix rule decides
alone. A Base that cannot be written is a warning: the next run judges that
file by the prefix rule, which is a stricter check rather than a wrong answer.

"""

from __future__ import annotations

import hashlib
import pathlib


# What the Base says about one file, when it says anything.
LOCAL = "local"        # only this machine moved off the Base: its copy wins
ARCHIVE = "archive"    # only the Archive moved off the Base: its copy wins


def digest(canonical: bytes) -> str:
    """The Base of one file: sha256 of its canonical (re-keyed) bytes, the
    same bytes push packs and pull compares, so two machines agree on it."""
    return hashlib.sha256(canonical).hexdigest()


def decide(local: bytes, incoming: bytes, base) -> str | None:
    """Which side moved off the Base, or None when the Base does not decide:
    there is none, the copies are the same, or both moved."""
    if base is None or local == incoming:
        return None
    local_moved = digest(local) != base
    archive_moved = digest(incoming) != base
    if local_moved and not archive_moved:
        return LOCAL
    if archive_moved and not local_moved:
        return ARCHIVE
    return None


def project_conflict_dir(home, project_dir) -> pathlib.Path:
    """Where pull files a residue's divergent members: under ~/.carryon, by
    the name of the project directory they belong to (ADR-0002)."""
    return (pathlib.Path(home) / ".carryon" / "conflicts"
            / pathlib.PurePosixPath(project_dir).name)
