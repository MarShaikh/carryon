"""init, push, pull, pair - the orchestration that moves a Snapshot.

This module exists so the two halves of a Snapshot stay distinct all the way
to the Destination: a Setup goes through the existing fail-closed capture
engine and lands as one sealed object per machine (ADR-0014), a History goes
through discover/pack/encrypt and lands as one object per Session (ADR-0003),
and only this file sequences the two. They are both encrypted now and still
distinct, because what separates them was never the storage - it is that a
Setup is a replacement and a History accumulates.

Sequences is now the whole of it. The rules each command asks live one module
down; what is left here is the four commands, the order they ask in, and the
few helpers that cannot leave without dragging a command with them. Where the
rules went, in CONTEXT.md's words:

    pairing         Pairing - the one-time code, its two halves that never do
                    each other's job, and the payload it wraps
    state           what this machine has seen of each Archive - the
                    High-water mark, the Setup mark and the Bases - loaded
                    once per command and saved once
    history_legs    the History half of push and pull
    setup           this machine's Setup, read into memory, fail-closed
    setup_legs      the Setup half of push and pull
    stored_setup    what a Destination serves as a Setup: which one a pull
                    may use, and where each of its items may land

The Adapters a command carries from - excludes applied, handpicked paths added
(ADR-0008) - are passed down to every one of them, never swapped into a global.
"""

from __future__ import annotations

import argparse
import dataclasses
import contextlib
import json
import pathlib
import time
from datetime import datetime, timezone

from . import entries
from . import (archive, choosing, config, crypto, destinations,
               discovery, fs, history_legs, keyring, lock, prompting, rekey,
               setup, setup_legs, state)
from .adapters import ADAPTERS
from .model import (CATEGORIES, HISTORY, SETUP_CATEGORIES, Config, apply_excludes,
                    machine_name_refusal)
from .text import counted as _n, printable

# --- what the commands ask, from the modules that own it ---------------------
#
# Bare names, never reached for through the module: the bodies these belong to
# left this file verbatim, so a command below still calls `_land_session(...)`
# the way it did when the function was defined above it.
#
# The second reason is the one that makes this band look wrong, and is why it
# is fenced rather than left among the ordinary imports. Callers say sync.X -
# cli.py for the commands and the registry helpers, the suite for forty-odd
# names in test bodies - so `_no_state`, `_setup_target`, `PAIR_ALPHABET` and
# their like are load-bearing here while nothing in this file mentions them.
# Looking unused is the normal state of this band. A name may go only when
# neither a body below calls it nor a caller says sync.X, which is a question
# about the whole tree and not one this file can answer about itself.
from .pairing import (LOCATOR_CHARS, PAIR_ALPHABET,  # noqa: F401
                      PAIRING_TTL_SECONDS, SECRET_CHARS, new_pairing_code,
                      parse_pairing_code, _pairing_payload)


# --- shared helpers ----------------------------------------------------------


def _utc_now() -> str:
    return (datetime.now(timezone.utc).isoformat(timespec="seconds")
            .replace("+00:00", "Z"))


def _subset(value, known, label):
    """A comma-separated flag value as a validated set, or None for 'all'.

    THE subset parser - cli.py's commands call this one too. It had a
    near-identical twin there, and two spellings of one rule is how
    `capture --category all` came to refuse a category the user never typed
    while push accepted the same flag: the twin expanded 'all' to the full
    set, history included, and capture rightly refuses history. One parser,
    and 'all' means None, because None is what every gate downstream
    already reads as "everything" - including the one that decides whether
    a push writes the Setup MAC - and a second spelling of "everything" is
    a fork nothing can pin (ADR-0010's shape, one flag over).

    `all` belongs to the CATEGORY vocabulary alone (ADR-0012 teaches it to
    the category flag, not to this function in general). An agent named on
    --agent is a key in a registry, and a registry key spelled 'all' must
    stay selectable the day an adapter claims it - so on that axis the word
    remains what it always was: an unknown name, refused with the list.

    An argument that names nothing - '', or the ',' an empty shell variable
    joins to - is refused rather than read. Empty used to mean everything
    here and an empty SET in cli.py's twin (every leg gated off, exit 0,
    nothing carried in either direction), and a wrapper with an unset
    variable deserves a sentence, not whichever of those the command it ran
    happened to consult.
    """
    if value is None:
        return None
    chosen = {v.strip() for v in value.split(",") if v.strip()}
    if not chosen:
        raise SystemExit(
            f"--{label} names nothing - leave the flag out to mean "
            f"everything, or give it one of: {', '.join(known)}")
    all_ok = label == "category"
    unknown = chosen - set(known) - ({"all"} if all_ok else set())
    if unknown:
        raise SystemExit(
            f"unknown {label}: {', '.join(sorted(unknown))}\n"
            f"known {label}s: {', '.join(known)}")
    return None if all_ok and "all" in chosen else chosen


def _effective_adapters(cfg: Config, home) -> dict:
    filtered, unmatched = apply_excludes(ADAPTERS, cfg.excludes)
    for pattern in unmatched:
        print(f"note: exclude pattern {pattern!r} matched nothing")
    user = config.user_adapter(cfg, home)
    if user.items:
        filtered[user.key] = user
    return filtered


def _open_destination(home):
    cfg = config.load(home)
    if not cfg.destination:
        raise SystemExit(
            "no Destination configured - run `carryon init --dest SPEC` first")
    return cfg, destinations.from_spec(cfg.destination, home)


def _require_master(home, for_push: bool = False) -> bytes:
    """The master key, or a refusal naming what to do about not having one.

    `for_push` adds the cure that is only a cure on the way OUT. Since
    ADR-0014 a Setup is sealed like everything else, so a push with no key
    writes nothing at all - and a user who wanted a readable Setup rather than
    a published one has somewhere to put it that is not somebody else's
    storage. Saying so here is the difference between a refusal that reads as
    a dead end and one that names the thing they were actually after.
    """
    master = keyring.fetch_master(home=home)
    if master is None:
        cure = ("this machine holds no master key - run `carryon init`, or "
                "`carryon init --join CODE --dest SPEC` with a code from "
                "`carryon pair` on an already-paired machine, or `carryon "
                "init --recover` with your recovery key if no paired machine "
                "is left")
        if for_push:
            cure += (". For an unencrypted copy of this Setup instead, run "
                     "`carryon capture --out DIR --apply`")
        raise SystemExit(cure)
    return master




# --- init --------------------------------------------------------------------


def _ask_key_file(fault) -> bool:
    """Put `--key-file` to the user when secret-tool finds no keyring.

    Only asked, never assumed (ADR-0004's 2026-10-29 amendment): the same
    failure comes from a desktop whose keyring is merely unreachable over
    SSH, where the key may be sitting. Without a terminal, or for any other
    keychain, the fault stands and names the flag.
    """
    if fault.backend != "secret-tool" or not prompting.available():
        raise fault
    print(f"No keyring answered on this machine ({fault.detail}). On a "
          "server or VM that is normal; on a desktop reached over SSH, the "
          "key may be in a keyring that is only locked, so answer no there.")
    if not prompting.confirm("Keep the master key in ~/.carryon/master.key "
                             "(mode 0600) instead?"):
        raise SystemExit("nothing was stored. Unlock or start the keyring "
                         "and run `carryon init` again, or run `carryon "
                         "init --key-file` to keep the key in the file.")
    return True


def init(args, home) -> int:
    home = pathlib.Path(home)
    key_file = getattr(args, "key_file", False)
    try:
        held = keyring.fetch_master(home=home, key_file=key_file)
    except keyring.KeychainFault as fault:
        # Onto args as well, because the join and recover legs read the
        # choice from there when they store the key they are handed.
        key_file = args.key_file = _ask_key_file(fault)
        held = keyring.fetch_master(home=home, key_file=key_file)
    if held is not None:
        raise SystemExit(
            "this machine already holds a master key, so it is already set "
            "up. To start over, remove the key from the keychain (service "
            "'carryon') or ~/.carryon/master.key first.")

    # Both legs that take a key ahead of the machine-name check below,
    # because a machine that kept its config takes its name from there and
    # not from the hostname - a hostname no name may be must not block it.
    if getattr(args, "recover", False):
        return _recover(args, home)
    if args.join:
        return _join(args, home)

    machine = _machine_name(args)

    spec = args.dest
    if not spec:
        # With a terminal on both ends, init asks; without one it prints the
        # candidates and exits exactly as it always did (ADR-0011). The old
        # third way - taking a lone candidate silently - is gone: nothing is
        # decided for the user, including the case with one obvious answer.
        candidates = destinations.detect_candidates(home)
        if prompting.available():
            spec = choosing.choose_destination(home, candidates)
        else:
            lines = [f"  {s:<44} {label}" for s, label in candidates]
            listing = "\n".join(lines) if lines else "  (none found)"
            raise SystemExit(
                "pick a Destination with --dest SPEC. Candidates on this "
                "machine:\n" + listing
                + f"\nA spec is {destinations.SPEC_FORMS}.")
    dest = destinations.from_spec(spec, home)  # validates the spec early
    # Both checks before anything is minted (ADR-0011). A refusal here has to
    # cost neither a key nor a config, for the same reason a refused machine
    # name does: `init` stores a master key before it saves anything else, so
    # the next run of the command it tells the user to make would refuse.
    choosing.confirm_fresh(dest)

    display, master = crypto.new_recovery_key()
    keyring.store_master(master, home=home, key_file=key_file)
    path = config.save(Config(machine=machine, destination=spec), home)

    choosing.report(dest)
    print(f"initialised: machine {machine!r}, Destination {dest.describe()}")
    print(f"config written to {path}")
    print()
    print("Your recovery key - shown once, never stored by carryon:")
    print()
    print(f"    {display}")
    print()
    print("Put it in your password manager now. It is the only way back into")
    print("the Archive if this machine's keychain is lost; there is no reset.")
    return 0


def _machine_name(args, fallback=None) -> str:
    """This machine's name for a fresh config, or a refusal naming why not.

    Here rather than at `config.save`, which is where `validate` would have
    caught it: by then this leg has minted and stored a master key (so a
    second `init` refuses, saying this machine already holds one), the join
    leg has already DELETED the pairing blob, which is one-time by design
    (ADR-0005), and the recover leg has asked for the recovery key. A refused
    name must cost none of them.

    `fallback` is the legs that take a key (`_existing_config`): a config
    that names no Destination yet may still name the machine, and that is
    the user's word over the hostname's.
    """
    machine = args.machine or fallback or Config.default().machine
    why = machine_name_refusal(machine)
    if why is not None:
        raise SystemExit(
            f"machine name {printable(machine)!r}: {why}."
            + ("" if args.machine else
               " That is this machine's hostname; name it explicitly with "
               "`carryon init --machine NAME`."))
    return machine


_NO_RECOVERY_KEY = ("nothing was entered - a paste that did not take; type "
                    "or paste the recovery key again")


def _ask_recovery_key() -> bytes:
    """The master key, from a recovery key typed at the terminal.

    Re-asked rather than refused on a parse error: the parse is a pure string
    check, so a typo costs nothing yet, and making someone re-run the command
    to correct one character of 32 would cost them the Destination dialogue
    as well. End of input cancels, as every question does.
    """
    while True:
        typed = prompting.secret("recovery key", blank=_NO_RECOVERY_KEY)
        try:
            return crypto.parse_recovery_key(typed)
        except crypto.CryptoError as exc:
            print(f"{exc} - try again")


def _same_destination(given: str, stored: str, home) -> bool:
    """Whether two specs name one place, not whether they are one string.

    The chooser stores '~/...' verbatim, which is what keeps an Archive
    machine-neutral, and a shell expands '~' before carryon ever sees a
    `--dest` - so the same Destination routinely arrives spelt two ways.
    Each spec is asked of from_spec, the one function that owns what a spec
    means, and compared by the line that names the place it resolved to.
    """
    if given == stored:
        return True
    return (destinations.from_spec(given, home).describe()
            == destinations.from_spec(stored, home).describe())


def _existing_config(args, home, leg: str, run: str, not_it: str,
                     unspent: str):
    """This machine's config, as a leg that takes a key keeps it.

    `--recover` and `--join` make the same move - a key arrives on a machine
    that holds none - and the machine they usually arrive on is one whose
    keychain entry is gone and whose config.json is not (ADR-0004's
    2026-10-18 amendment, and ADR-0005's of the same date). A fresh config
    would undo its handpicks and, under another name, make it a new machine
    in the Archive. So a config that names a Destination is kept whole, and
    a flag that disagrees with it is refused; one that names none is built
    on; one that will not load is refused rather than written over.

    Returns the config, whether it is kept, the spec (None when nothing has
    named one yet), the machine name and the config's path. Everything here
    is local, so each leg calls it before its key, its code or the network
    can be spent.
    """
    path = fs.config_path(home)
    try:
        cfg = config.load(home)
    except SystemExit as exc:
        # load's own cure is written for plain `init`, which writes a fresh
        # config over the file. These legs keep the config rather than
        # writing one, so that cure would reach this same load and refuse
        # again.
        raise SystemExit(
            f"{exc}\n{leg} keeps this machine's config rather than "
            f"writing a new one, so fix {path} or remove it, then run "
            f"`{run}` again. {unspent}")
    if not cfg.destination:
        # A config with no Destination may still hold handpicks and a name,
        # so it is built on rather than replaced.
        return (cfg, False, args.dest,
                _machine_name(args, fallback=cfg.machine), path)
    spec, machine = cfg.destination, cfg.machine

    def disagrees(flag, given, have):
        return SystemExit(
            f"{flag} {printable(given)!r} disagrees with this machine's "
            f"config, which says {printable(have)!r} ({path}). {leg} "
            "puts the key back and keeps the config as it is, so changing "
            f"either is not {not_it}: drop {flag}, or edit that file "
            f"first. {unspent}")
    if args.dest is not None and not _same_destination(args.dest, spec, home):
        raise disagrees("--dest", args.dest, spec)
    if args.machine is not None and args.machine != machine:
        raise disagrees("--machine", args.machine, machine)
    return cfg, True, spec, machine, path


def _take_key(home, cfg, kept, spec, machine, master, seen, revision,
              key_file=False) -> None:
    """Store what a leg that takes a key has proved, config first.

    A config with no key is a machine a re-run takes the key back on, by
    the kept-config path; a key with no config is one every later `init`
    refuses as already holding a key. So a config that is not kept is
    written before the key (the recover leg's review finding 1). The
    revision goes under the config's spelling of the spec, which is the one
    every later push and pull looks the mark up by.
    """
    if not kept:
        config.save(dataclasses.replace(cfg, destination=spec, machine=machine), home)
    keyring.store_master(master, home=home, key_file=key_file)
    seen.see(revision)
    _ = state.save(seen)


def _say_config(kept, path) -> None:
    if kept:
        print(f"kept the existing config at {path}")
    else:
        print(f"config written to {path}")


def _recover(args, home) -> int:
    """`init --recover`: take a recovery key back (ADR-0004's 2026-10-18
    amendment).

    The order is the decision. A terminal first, because the key is asked
    for and never read from anywhere else. Then everything that can be
    refused without the key - a config that will not load, one the flags
    disagree with, a machine name no Archive may hold. Then the key,
    re-asked until it parses. Then the Destination, its probe, and the
    Index the key has to open - re-asking the key, against the same Index,
    until one does. Only after that is anything stored, so every refusal
    on the way leaves this machine exactly as it was.
    """
    if not prompting.available():
        raise SystemExit(
            "--recover needs a terminal, because the recovery key is typed "
            "at a prompt. Nothing was stored.")

    cfg, kept, spec, machine, path = _existing_config(
        args, home, "Recovery", "carryon init --recover", "recovery",
        "Nothing was stored.")

    print("Type the recovery key `carryon init` printed when this Archive "
          "was made. It is not echoed.")
    master = _ask_recovery_key()
    if spec is None:
        spec = choosing.choose_destination(
            home, destinations.detect_candidates(home))
    dest = destinations.from_spec(spec, home)
    choosing.confirm_recovering(dest)

    # The proof, read once: the bytes the key opens are the bytes the
    # catalogue comes from. Asked of the seal directly rather than read off
    # load_index's refusal, which answers 'wrong key' and 'not carryon's
    # Index' in one sentence - and here the first is the likely one, and a
    # key that parses but does not open is most often one slipped letter,
    # which must not cost the Destination dialogue above.
    blob = dest.read(archive.INDEX_KEY)
    if blob is None:
        index = archive.load_index(dest, master)
    else:
        while True:
            try:
                raw = crypto.unseal(blob, master, archive.INDEX_LABEL)
                break
            except crypto.CryptoError:
                print(f"that is not the recovery key for the Archive at "
                      f"{dest.describe()}: its Index will not open under it. "
                      "It may be a key from another `carryon init`, or one "
                      "letter off. Nothing has been stored - type it again, "
                      "or press Ctrl-D to stop.")
                master = _ask_recovery_key()
        index = archive.parse_index(raw)
        # The verdict, as soon as it is known and before anything else is
        # said (ADR-0011's 2026-10-19 amendment): in a real run it came last,
        # under the probe report, and read as the key not working. After the
        # parse, which can still refuse, so "accepted" never precedes a
        # refusal (review finding 1).
        print(f"recovery key accepted: it opened the Archive's Index at "
              f"{dest.describe()}.")

    seen = state.load(home, spec)
    removed = state.removal_note(seen, index)
    if removed is not None:
        # Not _refuse_on_index_removal: its way out ends in a push, which a
        # machine with no key cannot make.
        raise SystemExit(
            f"refusing to recover: {removed}\nRestore an earlier copy of the "
            "Archive (a git Destination keeps one in its history), then run "
            "`carryon init --recover` again. Nothing was stored.")
    if index.absent:
        if archive.occupied(dest):
            raise SystemExit(
                f"there is no Index at {dest.describe()}, but there are "
                "carryon objects there, so the recovery key can't be "
                "checked. Restore an earlier copy of the Archive (a "
                "git Destination keeps one in its history), then run "
                "`carryon init --recover` again. Nothing was stored.")
        raise SystemExit(
            f"nothing to recover at {dest.describe()}: there is no Archive "
            "there to prove this recovery key against. Check the spec "
            "against the one your other machines use (a synced folder may "
            "still be syncing). To start a new Archive, run `carryon init` "
            "without --recover. Nothing was stored.")
    # A rollback warns rather than refuses: recovery writes nothing to the
    # Archive a stale catalogue could damage, and refusing would strand a
    # user whose Destination really did lose a write - pull's reasoning.
    state.warn_rolled_back(seen, index)

    _take_key(home, cfg, kept, spec, machine, master, seen, index.revision,
              getattr(args, "key_file", False))
    choosing.report(dest)
    print(f"recovered as {machine!r}: this machine opens the Archive again")
    _say_config(kept, path)
    return 0


def _join(args, home) -> int:
    # First, and before the dialogue below: parse_pairing_code is a pure
    # string check whose whole purpose is that a mangled code fails without
    # reaching the Destination. Asked after the prompts, it let a typo walk
    # the user through the Provider menu, put a live credential in
    # rclone.conf and create a billable bucket - and only then say the code
    # was never a code.
    code = parse_pairing_code(args.join)
    # Then the config, still before anything that can spend the code: the
    # code is one-time, so a refusal after the delete below would cost the
    # user the code as well (ADR-0005's 2026-10-18 amendment).
    unspent = "Nothing was stored, and the code is still good."
    cfg, kept, spec, machine, path = _existing_config(
        args, home, "Joining", "carryon init --join CODE",
        "joining this machine back", unspent)
    # Where the spec came from, for the refusals below that would otherwise
    # tell the user to check a spec they never typed (review finding 2).
    from_config = (f" No --dest was given, so carryon looked at "
                   f"{printable(spec)!r}, the Destination this machine's "
                   f"config names ({path}). If the code is for another "
                   "Archive, edit that file first."
                   if kept and args.dest is None else "")
    if not spec:
        # The same prompts as the other leg, then the code is spent
        # (ADR-0011): the second machine is the one that ADR is about, and
        # leaving it as the only path still needing --dest typed by hand
        # would put the friction exactly where it hurts.
        if prompting.available():
            spec = choosing.choose_destination(
                home, destinations.detect_candidates(home))
        else:
            raise SystemExit(
                "--join needs --dest: name the Destination the paired "
                f"machine uses. {unspent}")
    dest = destinations.from_spec(spec, home)

    # Read and delete are two steps, deliberately: the blob must survive a
    # failed unwrap AND a tampered payload, so the one-time delete happens
    # below, only once _pairing_payload has proved the code opened it.
    key = archive.pairing_key(code.locator)
    blob = dest.read(key)
    if blob is None:
        if not dest.list(archive.PREFIX + "/"):
            raise SystemExit(
                f"no Archive at {spec!r} - carryon found nothing "
                "there at all. Check the spec against the one `carryon "
                "pair` printed on the paired machine; a synced folder may "
                "also still be syncing." + from_config)
        raise SystemExit(
            "no pairing blob for that code - mistyped, already used, or "
            "never minted. Run `carryon pair` on a paired machine for a "
            "fresh one." + from_config)
    # The blob answered the join leg's occupancy question, so what is left
    # is reachability (ADR-0011) - and it runs BEFORE the unwrap because the
    # delete below is one-time: a code spent against a Destination this
    # machine cannot write to costs the code and leaves the machine unable
    # to push. A probe that fails here leaves the blob in place.
    choosing.confirm_joining(dest)
    try:
        raw = crypto.unwrap_key(blob, code.secret)
    except crypto.CryptoError:
        # Deliberately not deleted, and this is now the ordinary case for a
        # typo: the locator half still names the real blob, so burning it on
        # a failed unwrap would cost the user the code that works.
        raise SystemExit(
            "wrong or expired code - the pairing blob would not unwrap "
            "under it. The blob was left in place, so the right code still "
            "works; mint a fresh one with `carryon pair` if in doubt.")
    payload = _pairing_payload(raw)
    # One-time (ADR-0005): burnt on first successful read. `delete` answers
    # whether the store really stopped serving it, because on a Destination
    # whose verbs are another program's exit code it can report a delete it
    # did not make - and "burnt" is the whole of the one-time property. The
    # probe above wrote and deleted its own object, and confirmed only its
    # own delete: a store that lies selectively about THIS key is exactly
    # what nothing upstream can have noticed. Said here rather than left to
    # the report line the layer already prints, because what it MEANS is
    # this leg's: the code the user is holding still opens the Archive.
    burnt = dest.delete(key)
    # created_at is a finite float by now, checked above the delete: an
    # expired code is a real code and is burnt, a payload carryon did not
    # write is refused and left in place.
    if time.time() - payload["created_at"] > PAIRING_TTL_SECONDS:
        raise SystemExit(
            "that pairing code expired (codes live 24 hours) and has now "
            "been deleted - mint a fresh one with `carryon pair`")
    # After the expiry check, so that "accepted" never precedes a refusal of
    # the same code (ADR-0011's 2026-10-19 amendment).
    print(f"pairing code accepted: it unwrapped the key the paired machine "
          f"left at {dest.describe()}.")

    # What this machine knows about the Archive before it has ever read it:
    # the revision the pairing machine saw. It arrived inside the wrap, so
    # the Destination could not have written it, and from here on an Archive
    # serving no Index is a removal rather than a fresh one (ADR-0009).
    # The pairing machine read the Index to mint the code, so a mark this
    # machine kept that is ahead of it is a rollback - --recover warns
    # there, and so does this (review finding 1), rather than leave the
    # next push to be the first to say so.
    revision = payload["index_revision"]
    seen = state.load(home, spec)
    state.warn_rolled_back(seen, archive.Index(revision=revision))
    _take_key(home, cfg, kept, spec, machine, payload["master_key"], seen, revision,
              getattr(args, "key_file", False))
    choosing.report(dest)
    print(f"paired as {machine!r}: this machine now opens the Archive")
    _say_config(kept, path)
    if not burnt:
        print(f"warning: the pairing blob at {printable(key)} is still in the "
              "Archive, so that code is STILL LIVE until it expires (24 "
              "hours) and anyone who has seen it can join with it. Remove "
              "that object by hand, or treat the code as known.")
    return 0


# --- push --------------------------------------------------------------------


def push(args, home) -> int:
    # The lock is taken inside, once the push knows it will write: a dry
    # run writes nothing and should not wait on anyone (lock.py).
    with contextlib.ExitStack() as held:
        return _push(args, pathlib.Path(home), held)


def _push(args, home, held) -> int:
    apply = bool(getattr(args, "apply", False))
    verbose = bool(getattr(args, "verbose", False))
    cfg, dest = _open_destination(home)
    machine = cfg.machine
    now = _utc_now()

    effective = _effective_adapters(cfg, home)
    want_agents = _subset(getattr(args, "agent", None), effective, "agent")
    want_categories = _subset(getattr(args, "category", None), CATEGORIES,
                              "category")
    setup_categories = (set(SETUP_CATEGORIES) if want_categories is None
                        else want_categories & set(SETUP_CATEGORIES))
    do_history = want_categories is None or HISTORY in want_categories

    # Every push needs the key, History or not (ADR-0014): with both halves
    # sealed there is nothing a keyless push could write. A machine whose
    # keychain entry is gone pairs again rather than publishing in the clear.
    master = _require_master(home, for_push=True)
    if apply:
        # Before the Index is read: what the lock protects is the read,
        # the additions and the seal back, as one step.
        held.enter_context(lock.archive_lock(home))

    print(f"Pushing to {dest.describe()}\n" if apply
          else f"Dry run: would push to {dest.describe()}\n")

    # Before a byte is written anywhere, Setup half included: a push onto an
    # Index this machine has already seen past destroys catalogue entries
    # rather than merely hiding them.
    index = archive.load_index(dest, master)
    index_refused = index.refused
    st = held.enter_context(state.held(home, cfg.destination, keep=apply))
    known_bases = st.bases if do_history else {}
    if apply:
        # Removal first: it is the more specific reading of the same missing
        # number, and it names what actually happened.
        state.refuse_removed(st, index, "push")
        state.refuse_rolled_back(st, index)
        # Recorded here rather than only beside save_index below, because
        # what the mark answers is 'has this machine ever read an Index at
        # this Destination' and it has, whether or not this push turns out
        # to change anything worth sealing.
        st.see(index.revision)
    else:
        note = state.removal_note(st, index) or state.rollback_note(st, index)
        if note:
            print(f"warning: {note}\n--apply will refuse until that is "
                  "sorted out.\n")

    # Setup half: collected in memory, fail-closed (ADR-0001), sealed whole or merged onto
    # the stored one. One value goes into the sealed Setup and into the Index entry beside it,
    # so a pull can tell the tree this push meant from every earlier one (crypto.new_stamp).
    setup_stamp = crypto.new_stamp()
    leg = history_legs.Leg(dest, master, index, home, apply)
    choice = setup.Choice(effective, frozenset(setup_categories),
                          None if want_agents is None else frozenset(want_agents),
                          verbose=verbose, in_sync=bool(getattr(args, "in_sync", False)))
    setup_pushed = setup_legs.push(leg, choice, machine, (now, setup_stamp))

    # History half: incremental per Session against the Index (ADR-0003).
    pushed = found = None
    if do_history:
        found = discovery.discover(home, [a for key, a in effective.items()
                                          if not want_agents or key in want_agents])
        pushed = history_legs.push(leg, found, known_bases, machine, now)
    index_changed = bool(pushed and pushed.changed)
    if setup_pushed.pushed:
        # The seal already says a key holder wrote this Setup (ADR-0014). What the Index has
        # to carry is the question no seal answers: WHICH of the Setups that open is current.
        index.setups[machine] = entries.SetupEntry(now, setup_stamp)
        index_changed = True
    if apply and index_changed:
        archive.save_index(dest, master, index)
        st.see(index.revision)
    if setup_pushed.pushed:
        # After the Index is sealed, so the mark never names a stamp the Index does not. A
        # partial Setup has no digest of this machine's whole Setup, and the mark goes rather
        # than lies (ADR-0015).
        st.setup_mark = (None if setup_pushed.digest is None
                         else state.SetupMark(setup_stamp, setup_pushed.digest))
    if apply:
        # After the Index is sealed, so a Base never records an agreement
        # with a stored tree the Index does not name. A push replaces the
        # stored tree whole, so it replaces the project's Bases whole too.
        st.bases.update(pushed.agreed if pushed else {})

    # The report, in one place, so the two halves stay side by side. A
    # summary of what a user acts on, with the detail behind --verbose
    # (ADR-0016).
    verb = "pushed" if apply else "to push"
    for line in setup_pushed.lines:
        print(line)
    if pushed is not None and found is not None:
        for line in (history_legs.push_lines(pushed, verb, verbose=verbose)
                     + history_legs.found_lines(found, verbose=verbose)):
            print(line)
    if index_refused:
        # A push seals the catalogue again, so these are the entries it
        # carried through untouched rather than deleted (archive.save_index).
        count = len(index_refused)
        print(f"{_n(count, 'entry', 'entries')} in the Archive's Index "
              "couldn't be read - carried through unchanged:")
        for refusal in index_refused:
            print(f"  {printable(str(refusal.key))}: "
                  f"{printable(refusal.why)}")
    if not apply:
        print("\nDry run - add --apply to push")
    return setup_pushed.code


def _print_named(header: str, items: list, noun: str, plural: str = None,
                 indent: str = "    ") -> None:
    """A count and the things behind it, or nothing when there are none."""
    if items:
        print(header.format(n=_n(len(items), noun, plural)))
        for item in items:
            print(indent + item)


# --- pull --------------------------------------------------------------------
#
# Everything below this line reads from the Destination, so everything below
# this line is handling input: a machine name, a stored MANIFEST, a member of
# a stored tree, the ciphertext behind an Index entry. The failure mode is the
# same for all of them and it is neither of the two that come naturally.
# Never crash: an abort partway through a pull leaves a $HOME with someone
# else's History in it and no report saying what landed, and a hostile
# Destination can trigger one at will. Never go quiet either: an item dropped
# without a word reads as a restore that succeeded and is mysteriously short a
# file. Report and skip - name the thing, say why, carry on with the rest.


def _parse_maps(pairs) -> list:
    """The (OLD, NEW) pairs a pull will apply, having refused an unusable set.

    The door, and there used to be two. `rekey.map_refusal` states what a
    usable set is and cli.cmd_pull asked it - which left every other caller of
    `sync.pull` walking straight past: this project's own suites, and any
    future command that pulls. The rule is the same rule; where it is asked
    decides whether it is asked at all, so it is asked here, at the one
    function every pull takes its maps from, before the Destination is opened
    and before a byte is read.
    """
    maps = []
    for raw in pairs or []:
        if "=" not in raw:
            raise SystemExit(f"--map {raw!r}: expected OLD=NEW")
        old, new = raw.split("=", 1)
        if not old or not new:
            raise SystemExit(f"--map {raw!r}: OLD and NEW must be non-empty")
        maps.append((old, new))
    why = rekey.map_refusal(pairs)
    if why is not None:
        raise SystemExit(why)
    return maps


def _backup_root(home) -> pathlib.Path:
    """Where this pull's copies of the Setup files it replaces go.

    ADR-0002 permits a Setup to be replaced item by item because what was
    there goes to a timestamped backup first - "recoverably from the backup"
    is the sentence, and the backup is the whole of what makes the replacement
    acceptable. The stamp was `_utc_now()`, which is second granularity, so
    two pulls inside one second wrote into the same directory and copy2
    overwrote the first pull's copy with the second's. The file the user
    actually wanted back is the one the FIRST pull saved.

    crypto.new_stamp already argues this exact case one object over - "a
    timestamp is only as fine as the clock it is read from - two pushes in one
    second stamp the same string, and the second-granularity one carryon
    records is exactly that case" - so the same 128 bits from the OS go on the
    end of the timestamp. The timestamp stays in front because a user looking
    for last Tuesday's settings.json sorts this directory by name.

    Unguessable is a second thing it buys, and a welcome one rather than the
    point: a name an attacker can predict is a name they can plant a link at
    before the pull runs. Neither property is left to carry the rule on its
    own, because a name nobody can guess is luck rather than a guard: every
    file under this directory is created exclusively (O_EXCL, see `_backed_up`),
    so even a name that did somehow recur cannot cost anybody a saved copy -
    the second write is refused and reported instead of overwriting the first.
    """
    return (pathlib.Path(home) / ".carryon" / "backups"
            / f"{_utc_now()}-{crypto.new_stamp()}")


def pull(args, home) -> int:
    """Lay the Archive down here: union the History, replace the Setup
    (ADR-0002), restricted to `--category` where one was given (R6).

    The exit code means "something landed - or, on a dry run, was planned -
    that a person has to deal with", on one convention: `2 if apply else 1`,
    0 otherwise. Two things qualify (ADR-0012). A stored Setup carryon was
    offered and would not use (`setup_denied` below), which has been the code
    since the authentication rounds. And now a divergence - a Session whose
    mains have forked, a member inside one, or a residue file, wherever
    neither copy extends the other and the incoming one is filed under
    ~/.carryon/conflicts/. A divergence always printed a line and exited 0,
    which was survivable while pull was something you watched and is not
    survivable under `sync`, a command built to be run in a loop: a report
    nobody reads is not a report. An object the Archive would not open still
    ends in the SystemExit above the return, its own channel.
    """
    with contextlib.ExitStack() as held:
        return _pull(args, pathlib.Path(home), held)


def _pull(args, home, held) -> int:
    home = pathlib.Path(home)
    apply = bool(getattr(args, "apply", False))
    force = bool(getattr(args, "force", False))
    # Per-item lines go through `say`, which prints only under --verbose;
    # what a user acts on is collected and named in the summary (ADR-0016).
    verbose = bool(getattr(args, "verbose", False))

    def say(line: str) -> None:
        if verbose:
            print(line)
    maps = _parse_maps(getattr(args, "map", []))
    # The same three lines push derives, because `--category` means the same
    # thing on both legs (R6): `history` gates the Session AND residue legs -
    # a residue is part of a History - and the Setup leg restores only the
    # stored items whose category was chosen. No flag is everything, exactly
    # as before the flag existed.
    want_categories = _subset(getattr(args, "category", None), CATEGORIES,
                              "category")
    setup_categories = (set(SETUP_CATEGORIES) if want_categories is None
                        else want_categories & set(SETUP_CATEGORIES))
    do_history = want_categories is None or HISTORY in want_categories
    cfg, dest = _open_destination(home)
    master = _require_master(home)
    index = archive.load_index(dest, master)
    st = held.enter_context(state.held(home, cfg.destination, keep=apply))
    state.refuse_removed(st, index, "pull")

    print(f"Pulling from {dest.describe()}\n" if apply
          else f"Dry run: would pull from {dest.describe()}\n")
    state.warn_rolled_back(st, index)
    # Read before the mark is raised, since recording this pull's revision
    # would make the rollback invisible to the Setup half below.
    rolled_back = state.rollback_note(st, index)
    known_bases = st.bases if do_history else {}
    # One directory per pull for every file it replaces, Setup items and
    # memory files alike, so everything one run wrote over is in one place.
    backup_root = _backup_root(home)
    if apply:
        st.see(index.revision)

    effective = _effective_adapters(cfg, home)
    # Index entries archive.load_index set aside are named, and flag the exit
    # status, only when the leg they starve ran: a `--category knowledge`
    # pull was told to ignore the History catalogues.
    unreadable_entries = [
        (refusal.key, refusal.why) for refusal in index.refused
        if (do_history if refusal.catalogue in ("sessions", "projects")
            else bool(setup_categories))]
    found = pulled = None
    leg = history_legs.Leg(dest, master, index, home, apply)
    if do_history:
        found = discovery.discover(home, list(effective.values()))
        pulled = history_legs.pull(
            leg,
            history_legs.Pulling(found, effective, known_bases, backup_root,
                                 tuple(maps)))
        for line in pulled.lines:
            say(line)
    if apply and pulled is not None:
        st.bases.update(pulled.unchanged)
        for cwd, members in pulled.agreed.items():
            if members:
                st.bases.setdefault(cwd, {}).update(members)
        for cwd, members in pulled.filed.items():
            if members:
                st.filed.setdefault(cwd, {}).update(members)

    # Setup half: the one the Index vouches for, restored item by item after a backup
    # (ADR-0002), deferring to whatever already owns a path (ADR-0007).
    choice = setup.Choice(effective, frozenset(setup_categories),
                          in_sync=bool(getattr(args, "in_sync", False)), verbose=verbose)
    setup_pulled = setup_legs.pull(
        leg, setup_legs.Pulling(choice, None if rolled_back is None else str(st.path),
                                tuple(maps), force, backup_root))
    if setup_pulled.restored:
        st.setup_mark = setup_pulled.mark
    setup_lines, setup_denied = setup_pulled.lines, setup_pulled.denied
    verb = "pulled" if apply else "to pull"
    for line in setup_lines:
        print(line)
    if pulled is not None and found is not None:
        for line in history_legs.pull_lines(pulled, found, verb, backup_root):
            print(line)
    unrestorable = (pulled.unrestorable if pulled else []) + unreadable_entries
    unopenable = pulled.unopenable if pulled else []
    # The label is a catalogue key out of the Index and the why often quotes
    # one: both are strings this machine did not choose.
    unfinished_labels = {label for label, _why in
                         unopenable + unreadable_entries}
    _print_named(
        "{n} not restored:",
        [f"{printable(label)}: {printable(why)}"
         for label, why in unrestorable
         if label not in unfinished_labels],
        "Session or project", "Sessions or projects", indent="  ")
    unfinished = bool(unopenable or unreadable_entries)
    if unfinished:
        # Last, and only after everything else has landed and been reported.
        # An encrypted object this machine cannot open, or an Index entry it
        # could not read, is not the ordinary refusal ADR-0009 made a report
        # line: the recovery key already opened the Index, so the Archive
        # holds something a key holder did not write, or wrote wrong. That is
        # worth an exit status - but not worth losing the rest of a pull
        # over, which is why it fires here and not where it was found.
        #
        # A printed sentence and the flagged code, NOT a raise: under sync a
        # raise meant the push half never ran (ADR-0012). An object is
        # re-pushed from a machine that still holds the Session, and an
        # entry is re-written by any push that names it.
        count = len(unreadable_entries)
        parts = ([f"{_n(len(unopenable), 'object')} in the Archive couldn't "
                  "be opened"] if unopenable else [])
        if count:
            parts.append(f"{_n(count, 'Index entry', 'Index entries')} "
                         "couldn't be read")
        print(f"{' and '.join(parts)} - push again from a machine that "
              "still has them:\n"
              + "\n".join(f"  {printable(label)}: {printable(why)}"
                          for label, why in unopenable + unreadable_entries))
    # The same two numbers push uses for a Setup it refused, and for the same
    # reason: an exit status answers "did all of what you asked for happen".
    # A Setup is a replacement - it lands or it does not - so a stored Setup
    # carryon would not use is a pull that did less than it was asked, and
    # every check that catches one (a forged tag, a replayed tree, a Setup
    # nothing vouches for) used to print its refusal and report success. A
    # divergence joins it on the same convention (ADR-0012): a Session, a
    # member of one, or a residue file where neither copy extends the other
    # is the one outcome that genuinely needs a person - only they can say
    # what two transcripts of one conversation mean - and it is exactly what
    # a loop over `sync` would otherwise scroll past. The counters are the
    # ones the report lines above were printed from, so the code and the
    # report cannot disagree about what was filed. What stays 0 is what
    # ADR-0002 and ADR-0007 call the right answer: an Archive with no Setup
    # in it refused nothing, a path deferred to whatever already owns it is
    # carryon working as documented, and a member merely kept - local copy
    # ahead, or only held here - conflicted with nothing.
    #
    # On a dry run the divergence half of this is as good as the plan's
    # sight: a main Transcript's divergence is visible from the Index and
    # flags the 1, while a divergence buried in a Session's members or in a
    # residue file is only discovered by the bytes, which a plan does not
    # download - so an apply can return 2 where its dry run said 0. The
    # asymmetry is the dry run's documented shape (it reads catalogues, not
    # objects), not a counter someone forgot.
    divergence = bool(pulled and any(pulled.diverged.values()))
    flagged = setup_denied or divergence or unfinished
    if not apply:
        print("\nDry run - add --apply to pull")
    return (2 if apply else 1) if flagged else 0


# --- sync --------------------------------------------------------------------


def sync(args, home) -> int:
    """Carry the History both ways in one step: the pull half first, then
    the push half, and the order is the point rather than a convenience
    (ADR-0012). Push first and a Session the Archive is ahead on is skipped
    as BEHIND; the pull that follows unions it, and the merged copy this
    machine now holds does not reach the Archive until the NEXT push - so
    push-then-pull leaves the Archive a round stale, silently, at exit 0,
    for a user who typed both commands and has every reason to think they
    are done. Pull-first is that order made not-a-choice.

    Composition and nothing else. Each half runs as if typed - same config,
    same preconditions (_open_destination and _require_master already refuse
    with the sentences a user needs, and R8 adds none) - and sync differs
    from its halves in exactly one respect: its default category is
    `history`, the loop that is safe to run ten times a day, because a Setup
    carried both ways in a loop is the two-way sync ADR-0002 rules out of
    scope. The default lives here rather than in any parser, so the halves'
    own no-flag default (everything) is untouched.

    Between the halves a non-zero RETURN does not stop the run and a RAISE
    ends it, untouched - the distinction is load-bearing package-wide: a
    refusal raises SystemExit, a thing-to-look-at comes back as a code, and
    stopping on a landed divergence would let one divergent Session block
    the publication of everything else. The exit code is the max of the
    halves', so it keeps the meaning both already have: something landed
    that a person has to deal with.
    """
    apply = bool(getattr(args, "apply", False))
    # `is None`, never `or`: an empty --category must reach the parser and
    # be refused there like it is on the halves, not silently become the
    # default - a wrapper with an unset shell variable deserves the same
    # sentence from all three commands.
    category = getattr(args, "category", None)
    if category is None:
        category = HISTORY
    # Parsed here as well as in each half, for the two things only this
    # level can do with the answer: refuse a bad category BEFORE the pull
    # half opens the Destination, and know whether the Setup travels - which
    # decides which caveat the dry run below may honestly print.
    wanted = _subset(category, CATEGORIES, "category")
    setup_moves = wanted is None or bool(wanted & set(SETUP_CATEGORIES))
    # The pull half's namespace, spelled in full: --map and --force stay
    # pull-only flags (R11), so a sync runs the pull the way a bare `carryon
    # pull` would, and anyone needing either uses the half directly.
    verbose = bool(getattr(args, "verbose", False))
    pull_code = pull(argparse.Namespace(apply=apply, category=category,
                                        map=[], force=False, verbose=verbose,
                                        in_sync=True),
                     home)
    if not apply:
        # The plan's own limit, said between the halves where it applies
        # (R2) - and said differently per half-set, because the reassuring
        # version is FALSE when the Setup travels: a History union only
        # grows, but the pull's Setup leg REPLACES same-named local files
        # before the push half captures the disk, so a real run can publish
        # less or different Setup content than the plan above showed.
        if setup_moves:
            print("\nsync dry run: the real pull lands first and can replace "
                  "Setup files, so the real push may differ from the plan "
                  "below.\n")
        else:
            print("\nsync dry run: the real pull lands first, so the real "
                  "push can only carry more than the plan below.\n")
    push_code = push(argparse.Namespace(apply=apply, category=category,
                                        agent=None, verbose=verbose,
                                        in_sync=True), home)
    return max(pull_code, push_code)


# --- pair --------------------------------------------------------------------


def pair(args, home) -> int:
    home = pathlib.Path(home)
    cfg, dest = _open_destination(home)
    master = _require_master(home)
    with lock.archive_lock(home):
        return _pair(home, cfg, dest, master)


def _pair(home, cfg, dest, master) -> int:
    spec = cfg.destination

    # A pairing hands over more than the key. The joining machine has no way
    # of its own to learn that this Archive has an Index, and that fact is
    # the only thing that stops a deleted one reading to it as ADR-0004's
    # keyless Archive - so the revision travels in the payload, which is
    # wrapped under the pairing secret and therefore not the Destination's to
    # read or edit.
    #
    # An Archive with no Index at all gets one here rather than handing the
    # new machine a permanent 'nothing to check against'. Sealing an empty
    # catalogue over a real one would be the harm _refuse_on_rollback exists
    # to prevent, which is why the removal check runs first: past it, either
    # this machine has never seen an Index here, or there is one to read.
    index = archive.load_index(dest, master)
    with state.held(home, spec) as seen:
        state.refuse_removed(seen, index, "pair")
        if index.absent:
            archive.save_index(dest, master, index)
        revision = index.revision
        seen.see(revision)

    code = new_pairing_code()
    parts = parse_pairing_code(code)  # the same split the joining machine does
    payload = json.dumps({"master": master.hex(),
                          "created_at": time.time(),
                          "index_revision": revision}).encode("utf-8")
    archive.put_pairing(dest, parts.locator,
                        crypto.wrap_key(payload, parts.secret))

    print("Pairing code - on the new machine, run:")
    print()
    print(f"    carryon init --join {code} --dest {cfg.destination}")
    print()
    print("Use it once, within 24 hours.")
    if isinstance(dest, destinations.GitDestination):
        # "It works once" is false of this Destination: a delete is a
        # commit, and the blob stays in the repository's history for anyone
        # who can clone it. The one-time property is about what the Archive
        # SERVES, and git serves its past as well. No command rotates the
        # recovery key, so the cure is keeping the code private.
        print("This Destination is a git repository, so a used code can "
              "still be read from its history - keep the code private.")
    return 0
