"""A Setup on the way out - made machine-neutral, merged, overlaid and sealed.

What leaves this machine as the Archive's Setup half - one sealed object per
machine since ADR-0014. The neutralising below is not made redundant by the
seal: ADR-0006 says an Archive names no machine, and an Archive is read by
every machine paired to it, so a home path inside the ciphertext is still a
home path published to all of them. ADR-0006 is a whole-tree promise rather
than a manifest-field one: a hook command in settings.json spells the home out
as
readily as `source_home` does, so the neutralising runs over every file in the
staged tree and the two generated documents are re-rendered from the result.
What a rewrite cannot reach - a path outside $HOME, a spelling that differs
only by case, a file that does not decode - is withheld and named rather than
carried, because ADR-0006 forbids folding case and nothing here can tell a PNG
from a note.

The one non-obvious thing: a partial push MERGES onto what the Archive already
holds (manifest.merged). The stored MANIFEST goes through the one parser, and a
push refuses rather than merge onto one it cannot read: pull restores a Setup
solely from what the MANIFEST names, so a merge that dropped what it could not
read would drop it from every later pull.

Sits above authentication (which stored Setup the Index calls current) and
manifest (the one reader and writer of a MANIFEST).
"""

from __future__ import annotations

import pathlib
import shutil
import tempfile

from . import archive, rekey, restore
from . import manifest as mf
from .authentication import _stale_stamp, stamped_or_none
from .manifest import Manifest
from .text import printable


# --- how the Setup half spells this machine's home ---------------------------


def _home_forms(home) -> list:
    """Every spelling of this machine's home a captured value may carry.

    rekey owns the rule; this is here so the Setup half spells it the same
    way. The two did drift - the History half knew one spelling and turned a
    Transcript's '/private/var/.../home' into '/private~/...' - which is why
    the definition lives in one place now rather than two that agree by
    review.
    """
    return rekey.home_forms(home)


def _canon_home(value, home):
    """A single value in the Archive's machine-neutral form (ADR-0006).

    Every occurrence, not just a leading one: rekey.canonicalise_text rewrites
    the home wherever it sits in a value, because paths turn up in running
    prose as often as in fields. Two rewriters promising different things is
    how a leak survives the fix for it.
    """
    if value is None:
        return None
    return rekey.canon_path(value, home)


def _home_near_misses(text: str, home) -> int:
    """Hits that match the home case-insensitively only.

    ADR-0006 never folds case when rewriting - on a case-sensitive filesystem
    two spellings are two directories - so these are counted and reported
    rather than rewritten. rekey owns the counting rule; a second copy of it
    here would drift from the one the History half reports.
    """
    return sum(rekey._near_misses(text, form) for form in _home_forms(home))


# --- merging a partial capture onto what the Archive already holds -----------


def _neutralise_staged_setup(staging, manifest: Manifest, home) -> tuple:
    """The whole staged Setup made machine-neutral.
    (manifest, withheld, near, undecodable).

    Not just the two files carryon generates: a Setup carries the CONTENT of
    settings.json, CLAUDE.md and every skill, and a hook command or an
    instruction line spells the home out as readily as a manifest field does.
    CONTEXT.md's promise - what sits in the Archive does not mention your
    laptop's home at all - is a whole-tree promise, and re-keying the Setup
    the way ADR-0006 already re-keys a History is also what makes a restored
    hook path work on a machine whose home is somewhere else.

    RESTORE.md is re-rendered from the neutralised MANIFEST rather than
    scrubbed on its own. It is a rendering of that MANIFEST, and the two being
    written from different sources is exactly how resolved symlink targets
    reached a Destination while this was reported closed.

    A file that does not decode as UTF-8 is withheld and named, not carried.
    This used to be a skip, justified in a comment by images in a skill - but
    it was decided by the decoder rather than by intent, so it also covered
    every latin-1 note, every truncated log and every file with one stray
    byte in it, any of which can spell the home out and did travel verbatim
    into the Archive - in the clear when that was decided, and since ADR-0014
    sealed to a key every paired machine holds, which ADR-0006 rules out
    just the same. Nothing here can tell a PNG
    from a note, and a Setup that names this machine is what ADR-0006 rules
    out, so the file stays here and the push report names it. Deleting it
    from the staging tree is what withholds it: a full push mirrors that tree
    onto the Archive, so one also clears a file an earlier version published.
    """
    staging = pathlib.Path(staging)
    generated = {staging / "MANIFEST.json", staging / "RESTORE.md"}
    near = 0
    undecodable = []
    for path in sorted(p for p in staging.rglob("*")
                       if p.is_file() and not p.is_symlink()):
        if path in generated:
            continue
        data = path.read_bytes()
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            undecodable.append(path.relative_to(staging).as_posix())
            path.unlink()
            continue
        near += _home_near_misses(text, home)
        neutral_text = _canon_home(text, home)
        if neutral_text != text:
            path.write_bytes(neutral_text.encode("utf-8"))

    neutral, withheld = mf.neutral(manifest, home)
    path = staging / "MANIFEST.json"
    if path.is_file():
        path.write_bytes(mf.dumps(neutral))
        (staging / "RESTORE.md").write_text(restore.build_restore(neutral))
    return neutral, withheld, near, undecodable


# --- overlaying a partial Setup onto the Archive -----------------------------


def _push_partial_setup(dest, master, machine, staging, manifest,
                        pushed_categories, withheld=(),
                        index_entry=None, pushed_at="",
                        stamp="") -> None:
    """Overlay a partial capture onto the Archive's Setup, MANIFEST included.

    Files not selected this time survive because an overlay never deletes;
    the MANIFEST and RESTORE.md are regenerated from the merged view so they
    keep describing the whole stored tree, not just this push's slice.

    A Setup is ONE sealed object (ADR-0014), so an overlay is: unseal the
    stored tree into a temp dir, copy this push's slice over it, delete the
    withheld, re-seal, write one object. The stored tree is read through
    `archive.get_setup`, so the seal has already proved a key holder wrote the
    MANIFEST this function merges.

    Withheld files are the one thing an overlay deletes, and that is the
    point: withholding is done by removing the file from the staging tree,
    which on a FULL push is a deletion because the whole object is replaced.
    Here the stored copy would otherwise survive underneath, with the source
    machine's home inside it, while the report said it had gone.

    What sealing does NOT prove is that the stored tree is the CURRENT one,
    and this door has to ask. Carrying a superseded tree forward into a new
    object under a new stamp launders it into the current Setup, signed by the
    user's own key, at exit 0 - the exact failure `_stale_stamp` was written
    against, arriving through the push leg rather than the pull. The check runs
    before a byte is written, so the refusal leaves the Archive untouched.

    A Destination with no stored Setup for this machine is not a refusal: it is
    every first partial push. It is named, and this push writes what it
    captured. That holds only while the Index records no Setup for the
    machine either; a stored Setup that is missing despite that record, will
    not open, or was not served is refused, because merging onto nothing
    drops every category this push did not select.
    """
    prefix = archive.setup_prefix(machine)
    staging = pathlib.Path(staging)
    with tempfile.TemporaryDirectory(prefix="carryon-overlay-") as merged_dir:
        base = pathlib.Path(merged_dir)
        stored = None
        try:
            archive.get_setup(dest, master, machine, base)
        except archive.SetupMissing as exc:
            if index_entry:
                # The Index records a Setup the Archive no longer holds - a
                # deletion, not a first push. Sealing the slice alone would
                # make the deletion permanent for every category not
                # selected.
                raise SystemExit(
                    "refusing a partial Setup push: the encrypted Index "
                    f"records a Setup for '{printable(machine)}' and the "
                    "Archive holds no object for it, so a partial push has "
                    "nothing to merge onto and would drop every item it did "
                    "not select. Push the whole Setup (`carryon push "
                    "--apply` with no --category or --agent) to replace it.")
            # No stored Setup and no record of one: every first partial push.
            print(f"  note     {printable(prefix)} - nothing to overlay onto "
                  f"({exc})")
        except archive.ObjectRefused as exc:
            # A Setup that will not open, or a Destination that failed to
            # serve it, is not an Archive with no Setup. Reading it as one
            # sealed this push's slice over the whole stored Setup at exit 0
            # - the harm an unreadable MANIFEST stops the push over.
            raise SystemExit(
                "refusing a partial Setup push: the stored Setup could not "
                f"be read to merge onto ({exc}). Carrying on would drop "
                "every item this push did not select. Push the whole Setup "
                "(`carryon push --apply` with no --category or --agent) to "
                "replace it.")
        else:
            stamped = stamped_or_none(base)
            if stamped is None or _stale_stamp(stamped, index_entry):
                # The push door's half of the freshness rule, and the reason
                # this function cannot simply trust what unsealed. Carrying a
                # superseded tree forward into a NEW object under a NEW stamp
                # is how a replayed Setup gets laundered into the current one
                # - by the user's own key, at exit 0. A full push is the cure
                # because it replaces the tree with content read from here.
                raise SystemExit(
                    f"refusing a partial Setup push: the Archive's stored "
                    f"Setup for '{printable(machine)}' is not the one the "
                    "encrypted Index records as current. A partial push "
                    "merges that tree into the one it seals, so carrying on "
                    "would put this machine's key behind an earlier Setup "
                    "served back in its place. Push the whole Setup "
                    "(`carryon push --apply` with no --category or --agent) "
                    "to replace it.")
            stored = mf.read(base)
            if isinstance(stored, str):
                raise SystemExit(
                    f"refusing a partial Setup push: {stored} - in the "
                    f"Archive's stored Setup ({printable(prefix)}.tar.enc). "
                    "A partial push merges onto it, so carrying on would "
                    "drop every item this push did not select. Push the "
                    "whole Setup (`carryon push --apply` with no --category "
                    "or --agent) to replace it.")
        # The overlay itself: this push's slice lands on top of the stored
        # tree, and what it did not capture survives underneath. Files are
        # copied rather than the staging dir being packed directly, which is
        # the whole difference between a partial push and a full one.
        for path in sorted(p for p in staging.rglob("*")
                           if p.is_file() and not p.is_symlink()):
            target = base / path.relative_to(staging)
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(str(path), str(target))
        # Withheld files are the one thing an overlay deletes, and that is the
        # point: withholding is done by removing the file from the staging
        # tree, which on a full push is a deletion because the object is
        # replaced whole. Here the stored copy would survive underneath, with
        # the source machine's home inside it, while the report said it had
        # not gone.
        for rel in withheld:
            (base / rel).unlink(missing_ok=True)
        if stored is not None:
            merged = mf.merged(stored, manifest, pushed_categories)
            (base / "MANIFEST.json").write_bytes(mf.dumps(merged))
            (base / "RESTORE.md").write_text(restore.build_restore(merged))
        (base / archive.SETUP_STAMP_NAME).write_bytes(
            archive.stamp_bytes(pushed_at, stamp))
        archive.put_setup(dest, master, machine, base)
