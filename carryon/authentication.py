"""Which stored Setup a key holder means you to have NOW.

"Did a master key holder write these bytes" is answered by the seal (ADR-0014):
a Setup that unseals under this machine's key, bound to this machine's name,
was written by a key holder.

"Is this the Setup they meant last" is not, and it is this module's whole
job. A seal says a key holder wrote these bytes AT
SOME TIME. Every sealed Setup a Destination has ever held goes on opening for
ever, so a versioned bucket, a git history or a synced folder's trash holds an
unlimited supply of objects that pass, and serving an old one back silently
undoes whatever the last push tightened. The push therefore stamps the sealed
tree and the encrypted Index with one fresh value, and the pull requires them
to agree.

The temptation ADR-0014 creates is to read "it unsealed" as "it is current".
Those are different sentences, and only the Index says the second - which is
why `_stale_stamp` is asked at BOTH doors into a Setup, in and out: asked on
the pull leg only, one ordinary `push --category config` launders a replayed
tree.

A leaf over archive and nothing else in this package.
"""

from __future__ import annotations

import hmac
import pathlib

from . import archive
from .text import printable


# --- the Index's record, and the freshness rule both doors ask ---------------


def _index_setup_entry(index, machine: str):
    """The Index's record of `machine`'s last Setup push, or None."""
    return None if index is None else index.setups.get(machine)


def _stale_stamp(stamped, entry) -> bool:
    """Whether the stored Setup is not the one the Index records (ADR-0014).

    An empty stamp matches nothing: carryon never writes one, and two of them agreeing
    would vouch for a Setup no push stamped."""
    return (entry is None or not entry.stamp
            or not hmac.compare_digest(_bytes(stamped["stamp"]), _bytes(entry.stamp)))


def _bytes(stamp: str) -> bytes:
    """compare_digest raises on a str that is not ASCII, and a stamp is read from the Archive."""
    return stamp.encode("utf-8", "surrogatepass")


def stamped_or_none(staging):
    path = pathlib.Path(staging) / archive.SETUP_STAMP_NAME
    try:
        raw = path.read_bytes()
    except OSError:
        return None
    return archive.read_stamp(raw)


def setup_freshness(staging, source, entry):
    """Why the unpacked Setup is not the current one, or None."""
    stamped = stamped_or_none(staging)
    head = f"the stored Setup for machine '{printable(source)}' "
    tail = " Push the Setup again from a machine with the master key."
    if stamped is None:
        return [head + "has no freshness stamp, so nothing says it is the "
                "current one." + tail]
    if _stale_stamp(stamped, entry):
        return [head + "is an older one (pushed "
                f"{printable(stamped['pushed_at'] or 'at no recorded time')}) "
                "than the Index records as current ("
                f"{printable((entry.pushed_at if entry else '') or 'no time')})."
                + tail]
    return None
