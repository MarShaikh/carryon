"""The capture engine.

Interprets adapter declarations. Knows nothing about any particular agent - if
you find yourself adding an `if key == "cursor"` here, it belongs in the
adapter or in a new item kind.

The one rule the engine applies for itself is what it may read at all: no path
it walks may land in carryon's own state (~/.carryon), or outside $HOME. That
check used to sit in `sync.push`, the caller that happened to have been
reviewed, so `carryon capture --out DIR --apply` - which reaches this same
engine over the same trees, and writes a plaintext Setup the README calls safe
for a private git repo - copied the fallback master key out through a symlink
and reported 'SECRET SCAN: clean' over it, because a key is bare hex no
credential pattern matches. A guard in one caller is a guard the next caller
does not have.

So it is asked twice, from one place. `run` refuses the whole capture up front
over anything in the declared set that reads what a Setup may not carry
(ADR-0001's posture), and every read the handlers then make goes through
`config.read_carryable`, which asks the same question of the file it actually
opens. `run` is the only way in - the handlers below need an Item and an
already-opened output root - so a fifth caller gets the up-front refusal
whether or not its author knew to ask for one, and `_read` is the only way to
bytes, so a sixth handler gets the per-file one. The rule itself is in
config.py, in one function, because the History engine needs the same answer
and two spellings of it is what put a hard link to the master key in a Session
tar while this leg refused the same file.

The second rule is that a walk reports rather than raises. Every read here is
of a path some other program owns and can change between one syscall and the
next: an everyday dotfiles link whose target moved, a mode-000 file, a FIFO,
a transcript rotated out from under the walk. Each of those used to leave a
traceback and a half-written Setup with no verdict printed at all - and worse,
the scanning walk and the copying walk disagreed about what a file was, so the
credential scan covered a set the copier did not. There is one list now, built
once, and everything not on it is named in the report - and one READ, so the
bytes the scanner saw are the bytes that are written rather than a second
read of the same name.

The third rule is about the other end. `--out` is a required argument holding
whatever path the user typed; carryon makes it, never clears it, and has no
idea what else is in it. It was excused in the write allowlist as "carryon's
own capture output directory", which is the same sentence that was true of
nothing: a link planted at an item's landing path - `out/claude/settings.json`
pointing into a dotfiles repo - was followed, that repo's file overwritten and
then chmodded to match. So every write this engine makes goes through
`_write_owned`, which asks `fs.held_by` about the tree the user named,
exactly as the restore leg asks it about $HOME. One writer, so the archive
and the manifest cannot answer differently from the items.

That fix asked the question and then wrote, which is the gap the round after
it closed: the answer was about the path a syscall ago, and the `copymode`
after the write was a second follow of the same name. `_write_owned` is one
call into `fs.write_owned` now - the package's one writer, which asks
again on the descriptor the bytes go to and sets the mode there.

And `write_archive` used to hand the whole `--out` tree to `tar.add`, which
turns a directory into content in one call that meets no gate at all: a second
name for ~/.carryon/master.key sitting in that directory went into
setup.tar.gz verbatim, at exit 0, under 'SECRET SCAN: clean'. The archive is
built from members read through `config.read_carryable` now, like everything
else this engine reads.
"""

from __future__ import annotations

import hashlib
import io
import json
import pathlib
import tarfile
from datetime import datetime, timezone

from . import fs, __version__, config, development
from .adapters import ADAPTERS, is_installed
from .model import HISTORY, SETUP_CATEGORIES
from .config import state_identities, unsafe_reads
from .text import counted, printable
from .restore import build_restore
from .secrets import scan

HOME = pathlib.Path.home()  # goes when this module is rewritten (docs/simplify-plan.md)


def _why(exc: OSError) -> str:
    return exc.strerror or str(exc)


def tree_files(root: pathlib.Path) -> tuple:
    """(files, skipped): every ordinary file under `root` that this machine
    will actually hand over, and (path, why) for everything else.

    One list, because there used to be two. `tree_files` filtered on
    `is_file()` and `copy_tree` copied everything `not is_dir()`, so the set
    the credential scanner read and the set the engine copied were different
    sets: a broken link was scanned by neither and handed to copy2, which
    raised FileNotFoundError out of an apply that had already written earlier
    items; a FIFO was handed to copy2, which blocks on one forever. Whatever
    widens the gap next widens it silently, so there is no gap.

    is_file() swallows ENOENT, ENOTDIR, EBADF and ELOOP and re-raises
    everything else, EACCES included, so the questions are asked inside a
    guard. A directory that will not list is one skip line rather than a
    traceback out of `push`.
    """
    files, skipped = [], []
    try:
        entries = sorted(root.rglob("*"))
    except OSError as exc:
        return [], [(root, f"this machine would not list it ({_why(exc)})")]
    for path in entries:
        if ".git" in path.parts:
            continue
        try:
            if path.is_dir():
                continue
            if path.is_symlink() and not path.exists():
                skipped.append((path, "a link whose target is not there"))
                continue
            if not path.is_file():
                skipped.append(
                    (path, "not an ordinary file - a socket, a device or a "
                           "named pipe"))
                continue
        except OSError as exc:
            skipped.append((path, f"this machine would not look at it "
                                  f"({_why(exc)})"))
            continue
        files.append(path)
    return files, skipped


def _split_workshop(root: pathlib.Path, files) -> tuple:
    """(carried, declined): `files` minus the Development artifacts under
    `root`, and the directories those stood in - each named once, as an
    absolute path.

    The rule is development.workshop_prefix and the walk is tree_files; this
    is only the join between them, and it is module-level so that the engine
    and `doctor` share it. A doctor that answered this question its own way
    would be a doctor that could disagree with the capture it is describing,
    which is the same gap `tree_files`' own docstring exists to record.
    """
    carried, declined = [], set()
    for path in files:
        try:
            rel = path.relative_to(root)
        except ValueError:
            # A member the walk reached from outside the tree is nothing this
            # rule has an opinion about. Carry it, and leave it to the gates
            # that do have one.
            carried.append(path)
            continue
        prefix = development.workshop_prefix(rel)
        if prefix is None:
            carried.append(path)
            continue
        declined.add(root / prefix)
    return carried, sorted(declined)


def _vouched_roots(src: pathlib.Path, kind: str) -> list:
    """The directories a handler of `kind` walks under one declared Item.

    One for a tree. For a skills directory, one per REAL subdirectory, which
    is the set do_skills copies: a symlink into the shared store re-resolves
    on the other machine and carryon carries none of its bytes, so what is
    inside it is not this question's business.
    """
    try:
        if kind != "skills":
            return [src] if src.is_dir() else []
        return [path for path in sorted(src.iterdir())
                if not path.is_symlink() and path.is_dir()]
    except OSError:
        # Same posture as every other walk here: a path this machine will not
        # answer about is reported by whoever meets it, never raised out of a
        # question about what would be left behind.
        return []


def would_decline(adapter, home: pathlib.Path = HOME) -> list:
    """Every Development artifact directory a capture would leave out of the
    trees this adapter declares, $HOME-relative and sorted (ADR-0013).

    `doctor`'s half of ADR-0013, and it asks the engine rather than walking
    for itself. An unvouched adapter answers with nothing at all, because
    nothing is left out of a path the user named.
    """
    if not adapter.vouched:
        return []
    home = pathlib.Path(home)
    found = set()
    for item in adapter.items:
        if item.kind not in ("tree", "skills"):
            continue
        for root in _vouched_roots(home / item.src, item.kind):
            files, _ = tree_files(root)
            found.update(_split_workshop(root, files)[1])
    named = []
    for path in found:
        try:
            named.append(str(path.relative_to(home)))
        except ValueError:
            named.append(str(path))
    return sorted(named)


def _size(path: pathlib.Path) -> int:
    try:
        return path.stat().st_size
    except OSError:
        return 0


def _write_owned(target: pathlib.Path, data: bytes, root: pathlib.Path,
                 mode_from: pathlib.Path = None):
    """None once `data` is at `target`, or why carryon would not write there.

    The engine's ONE write, and it is now one call into the package's one
    writer rather than an ownership question with a Path.write_bytes after it.
    `--out` is a path the user names and carryon does not own the inside of; a
    link planted at an item's landing path is ADR-0007's harm by ADR-0007's
    own route, and this used to follow whatever was at the name by the time
    the write happened - then chmod the same name a second time, with
    `shutil.copymode`, which is the follow this function's own docstring ruled
    out. The mode goes on the descriptor now, where nothing can have swapped
    the file underneath it (fs.write_owned).
    """
    return fs.write_owned(target, data, root, mode=mode_from)


def copy_tree(src: pathlib.Path, dst: pathlib.Path, members, root) -> tuple:
    """Write exactly `members` - (path, bytes) pairs - into `dst` under their
    path relative to `src`.

    The BYTES are passed in, not just the list, and that is the whole of this
    function's remaining job. It used to take paths and hand each to
    shutil.copy2, which is a second read of a file the caller had already read
    for the credential scan - so the scanner and the copier answered about two
    different reads of the same name, and a project tree is a place where the
    file behind a name changes. Now the bytes that were scanned are the bytes
    that are written, and the only read of a user's file in this engine is
    config.read_carryable.

    `root` is the capture output directory, which is what the ownership
    question below is asked from - see `_write_owned`, the one write in this
    engine.
    """
    skipped = []
    copied = total = 0
    for path, data in members:
        target = dst / path.relative_to(src)
        why = _write_owned(target, data, root, mode_from=path)
        if why is not None:
            skipped.append((path, why))
            continue
        copied += 1
        total += len(data)
    return copied, total, skipped


class Capture:
    """Copies what an adapter declares, and records any credential it meets."""

    def __init__(self, out: pathlib.Path, dry: bool, home: pathlib.Path = HOME):
        self.out = out
        self.dry = dry
        self.home = home
        # Every per-item line. Nothing here prints: `capture` and `push` show
        # these under --verbose and word the findings in their own report
        # (ADR-0016).
        self.log = []
        # carryon's own state inodes, collected once for the whole capture and
        # handed to every read (config.carry_refusal). Same collection
        # state_reads makes for the walk that runs before this one, for the
        # same reason: the answer is identical for every file and this runs on
        # every push.
        self.identities = state_identities(home)
        self.findings = []
        self.files = 0
        self.bytes = 0
        # Paths this machine would not hand over, named as they are met and
        # counted at the end. Not the same thing as a credential finding: the
        # scan still reported nothing, and this says only that the capture
        # covers less than the adapters declare - a user who is not told reads
        # it as covering more.
        self.skipped = []
        # Development artifact directories left out of a vouched tree
        # (ADR-0013). A THIRD register, and the distinction is the point: a
        # skip is this machine declining to hand something over and may be
        # something to fix, a decline is carryon choosing and is working as
        # intended. Folding the two would make a Setup that covers less than
        # the adapters declare look the same as one that covers exactly what
        # it should.
        self.declined = []
        # What this capture would carry, by landing path: {rel: sha256}. Kept
        # in a dry run as well as a real one, because it is what the Setup
        # mark's digest is taken over (ADR-0015) and `status` asks for it
        # without writing anything.
        self.seen = {}

    def say(self, line: str) -> None:
        # Escaped here, once, for every per-item line: a carried skill's name
        # reached `push --verbose` raw through this log.
        self.log.append(printable(line))

    def _see(self, dst: pathlib.Path, data: bytes) -> None:
        try:
            rel = dst.relative_to(self.out).as_posix()
        except ValueError:
            rel = str(dst)
        self.seen[rel] = hashlib.sha256(data).hexdigest()

    def _check(self, label: str, data: bytes) -> None:
        hits = scan(data)
        if hits:
            self.findings.append((label, hits))

    def _write(self, dst: pathlib.Path, data: bytes, label: str = "") -> bool:
        """One file into the capture output, through the engine's one write.

        False when nothing was written, which the caller turns into the same
        answer it gives for an item it could not READ: named where it was met,
        and recorded as absent rather than as an item. A MANIFEST entry for a
        file that was never written is a restore that refuses it later
        (_capture_agent says so about the read side), and an item this machine
        would not write is no more present than one it would not read.
        """
        self._see(dst, data)
        if self.dry:
            return True
        why = _write_owned(dst, data, self.out)
        if why is not None:
            self.say(f"        -- {label or str(dst)}  not written: "
                  f"{why}")
            self.skipped.append((label or str(dst), why))
            return False
        self.files += 1
        self.bytes += len(data)
        return True

    def _named(self, path: pathlib.Path) -> str:
        """A path as the user would type it - relative to $HOME where it can
        be, and whatever it actually is where it cannot."""
        try:
            return str(path.relative_to(self.home))
        except ValueError:
            return str(path)

    def _report_skipped(self, skipped) -> None:
        """Name every path the walk would not take. Silence here reads as a
        capture that covered more than it did, which is the failure the whole
        report exists to prevent."""
        for path, why in skipped:
            rel = self._named(path)
            self.say(f"        -- {rel}  skipped: {why}")
            self.skipped.append((rel, why))

    def _decline(self, root: pathlib.Path, files, vouched: bool) -> tuple:
        """(carried, declined): a vouched tree's files minus its Development
        artifacts, and the directories those were left in (ADR-0013).

        Asked HERE rather than inside `tree_files`, and that is the whole
        design. `tree_files` answers what a walk found, and it is walked for
        every tree there is - including a handpicked one, which becomes an
        ordinary kind='tree' Item and must not be narrowed by anything
        (ADR-0008, config.user_adapter). The question this asks is about the
        DECLARATION rather than about the files, so it is asked where the
        declaration is known.

        The declined names are directories, one per tree however many files
        stood under it, and they are returned rather than reported from here:
        the caller puts them where excludes are named, because that is the
        class of thing they are.
        """
        if not vouched:
            return files, []
        carried, declined = _split_workshop(root, files)
        return carried, [self._named(path) for path in declined]

    def _report_declined(self, declined) -> None:
        """Name what carryon chose not to carry, in its own words.

        Not `skipped:` - that register means this machine would not hand
        something over, which is a shortfall a user may want to fix. This one
        is carryon working as intended, and a Setup that is smaller and truer
        for it.
        """
        for rel in declined:
            self.say(f"        ..  {rel}  left behind: "
                  f"{development.WHAT}")
            self.declined.append(rel)

    def _read(self, path):
        """One user file's bytes, or (None, why) - the engine's only read.

        config.read_carryable asks the gate and reads in one call, so nothing
        in this engine can obtain a user's bytes without having asked whether
        they may leave the machine (config.py). `state_reads` has already
        refused the whole capture over anything the walk would meet, which is
        ADR-0001's posture and the reason a hit here is impossible in a still
        filesystem; this is the same question asked of the file that is
        actually opened, in a tree other programs are writing to.

        The refusals it returns cover what used to be a traceback as well: a
        path the adapter names is still somebody else's file, mode 000 raises
        EACCES and a link whose target moved raises ENOENT, and both used to
        end `capture` and `push` with earlier items already written.
        """
        return config.read_carryable(path, self.home, self.identities)

    def do_file(self, src, dst, item, vouched: bool = False):
        """One declared file. None when this machine will not hand it over.

        `vouched` is taken and ignored, here and in do_json_strip: the
        dispatch in `_capture_agent` is uniform across kinds on purpose, and
        vouching decides what may be left out of a TREE. An Item naming one
        file is carried or it is not.
        """
        data, why = self._read(src)
        if data is None:
            self.say(f"      !!  {item.src:<46} skipped: {why}")
            self.skipped.append((item.src, why))
            return None
        self.say(f"      {item.src:<46} {len(data)/1024:>7.1f}K  {item.note}")
        self._check(item.src, data)
        if not self._write(dst, data, item.src):
            return None
        return {}

    def do_tree(self, src, dst, item, vouched: bool = False):
        files, skipped = tree_files(src)
        files, declined = self._decline(src, files, vouched)
        size = sum(_size(p) for p in files)
        self.say(f"      {item.src:<46} {len(files):>3} files {size/1024:>6.1f}K  {item.note}")
        readable = []
        for path in files:
            data, why = self._read(path)
            if data is None:
                skipped.append((path, why))
                continue
            self._check(str(path.relative_to(self.home)), data)
            self._see(dst / path.relative_to(src), data)
            readable.append((path, data))
        if not self.dry and readable:
            copied, written, failed = copy_tree(src, dst, readable,
                                                self.out)
            self.files += copied
            self.bytes += written
            skipped += failed
        self._report_skipped(skipped)
        self._report_declined(declined)
        return {"declined": declined}

    def do_json_strip(self, src, dst, item, vouched: bool = False):
        data, why = self._read(src)
        if data is None:
            self.say(f"      !!  {item.src:<46} skipped: {why}")
            self.skipped.append((item.src, why))
            return None
        try:
            raw = json.loads(data.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            # A config file half-written by a crashed editor is ordinary, and
            # a capture that dies on one has said nothing about the rest.
            why = f"it is not the JSON this item strips keys from ({exc})"
            self.say(f"      !!  {item.src:<46} skipped: {why}")
            self.skipped.append((item.src, why))
            return None
        if not isinstance(raw, dict):
            why = "it holds no JSON object"
            self.say(f"      !!  {item.src:<46} skipped: {why}")
            self.skipped.append((item.src, why))
            return None
        strip = set(item.strip)
        removed = sorted(k for k in raw if k in strip)
        body = json.dumps({k: v for k, v in raw.items() if k not in strip},
                          indent=2).encode()
        suffix = f" [stripped: {', '.join(removed)}]" if removed else ""
        self.say(f"      {item.src:<46} {len(body)/1024:>7.1f}K  {item.note}{suffix}")
        self._check(item.src, body)
        if not self._write(dst, body, item.src):
            return None
        return {"stripped_keys": removed}

    def do_skills(self, src, dst, item, vouched: bool = False):
        """Sort a skills directory into three groups.

        re-resolvable  a symlink into the shared store, recorded in a lock file
                       with its upstream, so the new machine re-installs it
        external       a symlink somewhere else - typically a dotfiles repo.
                       Whatever owns it will restore it, but the skills
                       installer will not, so it must be named rather than
                       quietly counted as handled
        carried        a real directory. No upstream: if it is not copied here,
                       it is gone

        resolve() is inside the guard because it answers a symlink loop with a
        RuntimeError on Python 3.9 and with the unresolved path on 3.13, and
        this code has to behave the same on both.
        """
        store = (self.home / item.resolvable_via).resolve() if item.resolvable_via else None

        resolvable, external, owned = [], {}, []
        skipped, declined = [], []
        try:
            entries = sorted(src.iterdir(), key=lambda p: p.name)
        except OSError as exc:
            entries = []
            skipped.append((src, f"this machine would not list it "
                                 f"({_why(exc)})"))
        for path in entries:
            try:
                if path.is_symlink():
                    target = path.resolve()
                    if store and store in target.parents:
                        resolvable.append(path.name)
                    else:
                        external[path.name] = str(target)
                elif path.is_dir():
                    owned.append(path)
            except (OSError, RuntimeError, ValueError) as exc:
                skipped.append((path, f"this machine would not look at it "
                                      f"({exc})"))

        self.say(f"      {item.src:<46} {len(owned):>3} carried, "
              f"{len(resolvable)} re-resolvable, {len(external)} external")
        for path in owned:
            self.say(f"        + {path.name}  (no upstream - lost if not carried)")
            files, bad = tree_files(path)
            skipped += bad
            # Per skill, not per skills directory: the name a user acts on is
            # `skills/mine/tests`, and one carried skill having a test tree
            # says nothing about the next one.
            files, left = self._decline(path, files, vouched)
            declined += left
            readable = []
            for f in files:
                data, why = self._read(f)
                if data is None:
                    skipped.append((f, why))
                    continue
                self._check(str(f.relative_to(self.home)), data)
                self._see(dst / path.name / f.relative_to(path), data)
                readable.append((f, data))
            if not self.dry:
                copied, written, failed = copy_tree(path, dst / path.name,
                                                    readable, self.out)
                self.files += copied
                self.bytes += written
                skipped += failed
        for name, target in external.items():
            self.say(f"        ~ {name}  managed elsewhere: {target}")
        self._report_skipped(skipped)
        self._report_declined(declined)

        return {"carried": [p.name for p in owned],
                "re_resolvable": resolvable,
                "external": external,
                "declined": declined}


# Every handler takes the same four arguments - source, landing path, Item,
# and whether the adapter that declared it vouches for its contents - because
# the dispatch below is one getattr and a kind that grew a private signature
# would be a kind the dispatcher had to know about by name.
HANDLERS = {
    "file": "do_file",
    "tree": "do_tree",
    "json-strip": "do_json_strip",
    "skills": "do_skills",
}


def _capture_agent(cap: Capture, adapter, want_categories: set) -> dict:
    entry = {
        "name": adapter.name,
        "verified_against": adapter.verified_against,
        "platforms": list(adapter.platforms),
        "items": [],
        "absent": [],
        "layout_drift": [],
        "excluded": [{"path": e.path, "what": e.what, "why": e.why}
                     for e in adapter.exclude],
    }

    for item in adapter.items:
        # A chats item names where the History lives, and the History has its
        # own pipeline. The Setup engine never copies one, whatever categories
        # were asked for: these are two different carriers, and a Transcript
        # travelling as a Setup item would be one neither side's rules were
        # written for.
        if item.kind == "chats":
            continue
        if item.category not in want_categories:
            continue
        src = cap.home / item.src
        try:
            present = src.exists()
        except OSError:
            present = False
        if not present:
            entry["absent"].append(item.src)
            # A path the adapter says should always be there, missing, usually
            # means the agent moved it. Say so rather than quietly capturing
            # less than the user expects.
            if item.required:
                entry["layout_drift"].append(item.src)
            continue
        if item.kind == "tree":
            files, skipped = tree_files(src)
            if not files and not skipped:
                entry["absent"].append(item.src + " (empty)")
                continue

        # None from a handler means this machine would not hand the item over
        # - unreadable, not the shape the item declares, or a landing path
        # inside `out` that something else holds. It is named where it was met
        # and recorded as absent, because a MANIFEST entry for a file that was
        # never written is a restore that refuses it later.
        extra = getattr(cap, HANDLERS[item.kind])(src, cap.out / item.dst,
                                                  item, adapter.vouched)
        if extra is None:
            entry["absent"].append(
                item.src + " (this machine would not hand it over)")
            continue
        # A Development artifact left out of a vouched tree is named where the
        # adapter's own exclusions are named, and deliberately not beside
        # layout_drift: drift is a vendor moving a path and is something to
        # look into, this is carryon declining to carry something and is the
        # same class of thing as an exclude (ADR-0013). One register means the
        # MANIFEST, the restore notes and everything downstream of them get it
        # without being taught a second word.
        entry["excluded"] += [{"path": path, "what": development.WHAT,
                               "why": development.WHY}
                              for path in extra.pop("declined", ())]
        record = {"src": item.src, "dst": item.dst, "kind": item.kind,
                  "category": item.category, "note": item.note}
        record.update(extra)
        entry["items"].append(record)

    if not entry["items"]:
        cap.say("      (nothing in the selected categories)")
    for missing in entry["layout_drift"]:
        cap.say(f"      !!  {missing} is missing - {adapter.name} may have moved it")
    return entry


def state_reads(want_agents, want_categories, home) -> list:
    """(item src, the path it reads, why) for every path this capture would
    read that a Setup must not carry. Empty means there is no such path.

    Asked over the selection `run` is about to walk - its categories, its
    --agent filter, never a chats item - minus the is_installed test, which is
    deliberate: a wider question here can only name a path the engine would
    not have read anyway, and an adapter that is not set up has no files for
    this to find. `config.unsafe_reads` expands each Item and asks again per
    member, because the rule has to cover a tree rather than only its name,
    and it compares file identity as well as spelling, because a hard link is
    a second name for the same bytes (config.py).

    The state directory's identities are collected once here and handed to
    every Item, rather than re-walked per Item: the answer is the same for all
    of them and this runs on every push.
    """
    identities = state_identities(home)
    found = []
    for key, adapter in sorted(ADAPTERS.items()):
        if want_agents and key not in want_agents:
            continue
        for item in adapter.items:
            if item.kind == "chats" or item.category not in want_categories:
                continue
            for rel, why in unsafe_reads(item.src, home, identities,
                                         item.kind):
                found.append((item.src, rel, why))
    return found


def print_refusal(found: list, verb: str) -> None:
    """ADR-0001's posture over what a Setup may read: name every offending
    path and produce nothing, rather than skip the item and carry on.

    A hit means the capture set is wrong - a link or a hard link planted in a
    captured directory, or a handpicked path that should never have been one -
    and half a Setup is not a better outcome than none. `push` and `capture`
    print it in the same words, because it is the same capture set refused.
    Names go through `printable`: a filename may hold a newline or a CSI
    escape, and the line naming the refusal is the whole safety property here.
    """
    print(f"Setup: not {verb} - carryon won't carry these paths:")
    for src, rel, why in found:
        inside = f" (in ~/{printable(src)})" if src != rel else ""
        print(f"  ~/{printable(rel)}{inside}: {printable(why)}")
    print("  Remove the link, or drop the path from `carry`.")


def run(out: pathlib.Path, dry: bool, want_agents=None, want_categories=None,
        home: pathlib.Path = HOME, archive: pathlib.Path = None,
        digest_into: dict = None, verbose: bool = False) -> tuple:
    """Capture into `out`, optionally also writing a .tar.gz.

    Returns (exit_code, manifest).

    The state check runs before the first adapter rather than over the
    manifest afterwards, so on a hit the key is never copied anywhere at all -
    not into `out`, which a refusal deliberately leaves in place for
    inspection, and not into the staging tree a push would go on to publish.

    `digest_into`, when given, receives the Setup's digest under "digest"
    once every item has been read and before MANIFEST.json is written, whose
    `captured_at` would make two captures of one home disagree (ADR-0015).
    """
    if want_categories and HISTORY in want_categories:
        raise SystemExit("history is pushed, not captured - use carryon push")
    want_categories = set(want_categories or SETUP_CATEGORIES)

    where = printable(str(out))
    print(f"Dry run: would capture into {where}\n" if dry
          else f"Capturing into {where}\n")

    found = state_reads(want_agents, want_categories, home)
    if found:
        print_refusal(found, "captured")
        return 1 if dry else 2, _new_manifest(want_categories, home)

    if not dry:
        # Naming a file where a directory belongs is the most ordinary
        # user-facing error there is, and house style answers one with a
        # SystemExit. `--out /dev/null --apply` and `--out <an existing file>`
        # were a NotADirectoryError out of the first item's write, three
        # printed lines into a capture - which is a Python type where a
        # sentence belongs, and it named the item rather than the argument.
        #
        # After the refusal above and not before it, so a capture that reads
        # something a Setup may not carry still leaves nothing behind at all -
        # not even the empty directory it would have written into.
        try:
            pathlib.Path(out).mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise SystemExit(
                f"--out {out}: carryon cannot capture into that ({_why(exc)}) "
                "- it needs a directory it can make or write in, and "
                "something else is standing at that name")

    cap, manifest = collect(out, dry, want_agents, want_categories, home,
                            digest_into)
    return _finish(cap, manifest, out, dry, archive, verbose)


def _new_manifest(want_categories, home) -> dict:
    return {
        "tool": "carryon",
        "version": __version__,
        "captured_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "source_home": str(home),
        "categories": sorted(want_categories),
        "scope": "A Setup: config + capability + knowledge. "
                 "History travels separately, encrypted.",
        "agents": {},
    }


def collect(out: pathlib.Path, dry: bool, want_agents, want_categories,
            home: pathlib.Path = HOME, digest_into: dict = None) -> tuple:
    """(Capture, manifest): every selected item captured into `out`, and
    MANIFEST.json and RESTORE.md beside them unless `dry`. Prints nothing;
    the per-item lines are on the Capture's `log`.

    The caller has already asked `state_reads` and refused on a hit, and
    prints its own report from what this returns (`print_summary`).

    `digest_into`, when given, receives the Setup's digest under "digest"
    once every item has been read and before MANIFEST.json is written, whose
    `captured_at` would make two captures of one home disagree (ADR-0015).
    """
    want_categories = set(want_categories or SETUP_CATEGORIES)
    cap = Capture(out, dry, home)
    manifest = _new_manifest(want_categories, home)

    for key, adapter in ADAPTERS.items():
        if want_agents and key not in want_agents:
            continue
        if not is_installed(key, home):
            cap.say(f"  --  {adapter.name}: not set up here, skipped")
            continue
        cap.say(f"  {adapter.name}  ({key})")
        manifest["agents"][key] = _capture_agent(cap, adapter, want_categories)
        cap.say("")

    if digest_into is not None:
        digest_into["digest"] = setup_digest(cap.seen, manifest["agents"])
        digest_into["paths"] = sorted(cap.seen)
    if not dry:
        # Through the same writer as every item, because these two say what
        # the capture was: a MANIFEST written through a link edits the tree
        # the link points at, and one that did not get written at all is a
        # directory a restore cannot read. Counted apart from the items.
        cap.items_written, cap.items_bytes = cap.files, cap.bytes
        cap._write(out / "MANIFEST.json",
                   json.dumps(manifest, indent=2).encode(), "MANIFEST.json")
        cap._write(out / "RESTORE.md", build_restore(manifest).encode(),
                   "RESTORE.md")
    return cap, manifest


def setup_digest(seen: dict, agents: dict) -> str:
    """One hex digest for a Setup as a capture saw it: every file it would
    carry, by landing path and content, and the per-agent manifest, which is
    where a skill linked into the shared store or a dotfiles repo is recorded
    rather than copied. Taken on the bytes as read, before re-keying, because
    the mark it feeds is only ever compared on the machine that took it.

    Only what the user's machine decides goes in: each item's record minus
    its note. An adapter's notes, exclusion reasons, platforms and
    verified_against are carryon's own words, and an upgrade that rewords
    one must not read as a Setup changed here."""
    shape = {key: [{k: v for k, v in record.items() if k != "note"}
                   for record in entry.get("items", ())]
             for key, entry in agents.items()}
    body = json.dumps({"files": seen, "agents": shape}, sort_keys=True,
                      separators=(",", ":"), default=str)
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


def write_archive(out: pathlib.Path, archive: pathlib.Path,
                  home: pathlib.Path = HOME, identities=None) -> list:
    """Pack the Setup into a single .tar.gz for a USB stick or AirDrop.
    Returns (path, why) for everything it would not pack.

    Everything is nested under one top-level directory so that unpacking on the
    other machine cannot scatter files across $HOME.

    It was one call - `tar.add(out, arcname=out.name)` - and that call is the
    eighth leg the state gate did not cover. `add` walks a directory and turns
    every file in it into content, `--out` is a path the user names and carryon
    never clears, and tarfile stores the first occurrence of an inode as an
    ordinary file: so `ln ~/.carryon/master.key out/notes.md` put the key's
    bytes in setup.tar.gz verbatim, at exit 0, under 'SECRET SCAN: clean' and
    a closing line saying private storage of any kind will do. Neither
    enforcement scanner could see it either - `add` was in no verb set, and an
    `open` on tarfile was excused wholesale.

    So the members are read through `config.read_carryable` like everything
    else this engine reads, and added from bytes. That also settles what a
    member IS: the walk is `tree_files`, so a fifo or a dangling link in the
    output directory is a named skip rather than something tarfile blocks on.

    The tar is built in memory and written through `_write_owned`, the one
    write in this engine, because the archive is a second path the user named
    and a link standing at it is the same edit of somebody else's tree.
    """
    home = pathlib.Path(home)
    if identities is None:
        identities = state_identities(home)
    files, skipped = tree_files(out)
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
        for path in files:
            data, why = config.read_carryable(path, home, identities)
            if data is None:
                skipped.append((path, why))
                continue
            info = tarfile.TarInfo(
                f"{out.name}/{path.relative_to(out).as_posix()}")
            info.size = len(data)
            try:
                info.mode = path.stat().st_mode & 0o777
            except OSError:
                pass
            tar.addfile(info, io.BytesIO(data))
    why = _write_owned(archive, buffer.getvalue(), archive.parent)
    if why is not None:
        raise SystemExit(f"{archive}: {why}")
    return skipped


def home_path_of(staged: str, manifest: dict) -> str:
    """A file's path under $HOME, from its path in the captured Setup: the
    item whose landing path holds it says where it came from."""
    for entry in manifest["agents"].values():
        for item in entry.get("items", ()):
            dst, src = item.get("dst"), item.get("src")
            if not (isinstance(dst, str) and isinstance(src, str)):
                continue
            if staged == dst:
                return src
            if staged.startswith(dst.rstrip("/") + "/"):
                return src.rstrip("/") + staged[len(dst.rstrip("/")):]
    return staged


def print_summary(state: str, cap: Capture, manifest: dict, secrets: str,
                  verbose: bool, extra=()) -> None:
    """The Setup half of a report: what was captured, then everything that
    did not go the way it was declared, each named (ADR-0016).

    `push` and `capture` both print it, so one capture set reads the same in
    either. `state` is the verb and how it travels, `secrets` how a file
    holding a possible secret travels, and `extra` lines of the caller's own
    go after the files this machine would not hand over.
    """
    names = ", ".join(entry["name"] for entry in manifest["agents"].values())
    print(f"Setup: {state} ({printable(names) or 'nothing set up here'})")
    if verbose:
        for line in cap.log:
            if line:
                print(line)
    for rel, why in cap.skipped:
        print(f"  not carried: {printable(rel)} - {printable(why)}")
    for line in extra:
        print(line)
    for entry in manifest["agents"].values():
        for item in entry.get("items", ()):
            for name, target in sorted(item.get("external", {}).items()):
                print(f"  not carried: {printable(item['src'])}/"
                      f"{printable(name)} - a link managed elsewhere "
                      f"({printable(target)})")
    for rel in cap.declined:
        print(f"  left out: {printable(rel)} (development files)")
    for entry in manifest["agents"].values():
        if entry["layout_drift"]:
            print(f"  {printable(entry['name'])}: "
                  f"{counted(len(entry['layout_drift']), 'expected path')} "
                  "missing - run `carryon doctor`")
    if cap.findings:
        print(f"  possible secrets in {counted(len(cap.findings), 'file')}, "
              f"{secrets}:")
        for label, hits in cap.findings:
            print(f"    {printable(label)} ({', '.join(hits)})")


NOT_ENCRYPTED = "This Setup is not encrypted - keep it somewhere private."


def _finish(cap: Capture, manifest: dict, out: pathlib.Path, dry: bool,
            archive: pathlib.Path = None, verbose: bool = False) -> tuple:
    """capture's report: push's Setup summary, then what was written and the
    one thing about it a user must not miss - it is not encrypted."""
    print_summary("to capture" if dry else "captured", cap, manifest,
                  "not encrypted", verbose)
    if dry:
        print("\nDry run - add --apply to write it")
        return 0, manifest

    print(f"\nWrote {counted(cap.items_written, 'file')} to "
          f"{printable(str(out))} - follow its RESTORE.md on the new machine")
    if archive:
        # Packed from what is in `out` now, which includes whatever was
        # already there - so its members go through the gate (write_archive)
        # and what it would not pack is named.
        skipped = write_archive(out, archive, cap.home, cap.identities)
        print(f"Packed {printable(str(out))} into {printable(str(archive))} "
              f"({archive.stat().st_size / 1024:.0f}K)")
        for path, why in skipped:
            print(f"  not packed: {printable(cap._named(path))} - "
                  f"{printable(why)}")
    print(NOT_ENCRYPTED)
    return 0, manifest
