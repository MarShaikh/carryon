"""`carryon init`: a new Archive, or this machine back onto one with --join or --recover.

A fresh init mints the recovery key - the trust root (ADR-0004) - and shows it once. Joining and
recovering put the master key back and keep any config this machine already has: a flag that
disagrees with it is refused rather than written over.
"""

import argparse
import dataclasses
import time
from dataclasses import dataclass
from pathlib import Path

from carryon import (
    archive,
    choosing,
    config,
    crypto,
    destinations,
    fs,
    keyring,
    pairing,
    prompting,
)
from carryon import state as states
from carryon.commands import common
from carryon.model import Config
from carryon.text import printable


@dataclass(frozen=True)
class Asked:
    dest: str | None
    machine: str | None
    join: str | None
    recover: bool
    key_file: bool

    @classmethod
    def of(cls, args: argparse.Namespace) -> "Asked":
        return cls(common.text(args, "dest"), common.text(args, "machine"),
                   common.text(args, "join"), common.flag(args, "recover"),
                   common.flag(args, "key_file"))


@dataclass(frozen=True)
class Wording:
    """How a refusal names the command it came from."""

    leg: str
    run: str
    not_it: str
    unspent: str


@dataclass(frozen=True)
class Existing:
    """The config a join or recovery keeps, or what it will write when there is none."""

    home: Path
    cfg: Config
    kept: bool
    spec: str | None
    machine: str
    path: Path


def run(args: argparse.Namespace, home: Path) -> int:
    home, asked = Path(home), Asked.of(args)
    try:
        held = keyring.fetch_master(home=home, key_file=asked.key_file)
    except keyring.KeychainFault as fault:
        asked = dataclasses.replace(asked, key_file=_ask_key_file(fault))
        held = keyring.fetch_master(home=home, key_file=asked.key_file)
    if held is not None:
        raise SystemExit("this machine already holds a master key, so it is already set up. To "
                         "start over, remove the key from the keychain (service 'carryon') or "
                         "~/.carryon/master.key first.")
    if asked.recover:
        return _recover(asked, home)
    if asked.join is not None:
        return _join(asked, home, asked.join)
    return _fresh(asked, home)


def _ask_key_file(fault: keyring.KeychainFault) -> bool:
    """On Linux with a terminal, offer the key file when no keyring answers."""
    if fault.backend != "secret-tool" or not prompting.available():
        raise fault
    print(f"No keyring answered on this machine ({fault.detail}). On a server or VM that is "
          "normal; on a desktop reached over SSH, the key may be in a keyring that is only "
          "locked, so answer no there.")
    if not prompting.confirm("Keep the master key in ~/.carryon/master.key (mode 0600) instead?"):
        raise SystemExit("nothing was stored. Unlock or start the keyring and run `carryon init` "
                         "again, or run `carryon init --key-file` to keep the key in the file.")
    return True


def _fresh(asked: Asked, home: Path) -> int:
    machine = common.machine_name(asked.machine)
    spec = asked.dest or _chosen(home)
    dest = destinations.from_spec(spec, home)  # validates the spec early
    choosing.confirm_fresh(dest)
    display, master = crypto.new_recovery_key()
    keyring.store_master(master, home=home, key_file=asked.key_file)
    path = config.save(Config(machine=machine, destination=spec), home)
    choosing.report(dest)
    print(f"initialised: machine {machine!r}, Destination {dest.describe()}\n"
          f"config written to {path}\n\n"
          "Your recovery key - shown once, never stored by carryon:\n\n"
          f"    {display}\n\n"
          "Put it in your password manager now. It is the only way back into\n"
          "the Archive if this machine's keychain is lost; there is no reset.")
    return 0


def _chosen(home: Path) -> str:
    candidates = destinations.detect_candidates(home)
    if prompting.available():
        return choosing.choose_destination(candidates)
    listing = "\n".join(f"  {s:<44} {label}" for s, label in candidates) or "  (none found)"
    raise SystemExit("pick a Destination with --dest SPEC. Candidates on this machine:\n"
                     f"{listing}\nA spec is {destinations.SPEC_FORMS}.")


def _same_destination(given: str, stored: str, home: Path) -> bool:
    return given == stored or (destinations.from_spec(given, home).describe()
                               == destinations.from_spec(stored, home).describe())


def existing(asked: Asked, home: Path, said: Wording) -> Existing:
    """The config to keep. A --dest or --machine that disagrees with it is refused."""
    path = fs.config_path(home)
    try:
        cfg = config.load(home)
    except SystemExit as exc:
        raise SystemExit(f"{exc}\n{said.leg} keeps this machine's config rather than writing a "
                         f"new one, so fix {path} or remove it, then run `{said.run}` again. "
                         f"{said.unspent}") from None
    if not cfg.destination:
        return Existing(home, cfg, kept=False, spec=asked.dest,
                        machine=common.machine_name(asked.machine, fallback=cfg.machine),
                        path=path)
    for flag, given, have in (("--dest", asked.dest, cfg.destination),
                              ("--machine", asked.machine, cfg.machine)):
        same = (given is None or (_same_destination(given, have, home) if flag == "--dest"
                                  else given == have))
        if not same:
            raise SystemExit(
                f"{flag} {printable(given or '')!r} disagrees with this machine's config, which "
                f"says {printable(have)!r} ({path}). {said.leg} puts the key back and keeps the "
                f"config as it is, so changing either is not {said.not_it}: drop {flag}, or "
                f"edit that file first. {said.unspent}")
    return Existing(home, cfg, kept=True, spec=cfg.destination, machine=cfg.machine, path=path)


def take_key(have: Existing, spec: str, master: bytes, seen: states.State, *,
             key_file: bool) -> None:
    """Store the key, write the config unless one is kept, and save what `seen` has noted."""
    if not have.kept:
        _ = config.save(dataclasses.replace(have.cfg, destination=spec, machine=have.machine),
                        have.home)
    keyring.store_master(master, home=have.home, key_file=key_file)
    _ = states.save(seen)


def config_line(have: Existing) -> str:
    return (f"kept the existing config at {have.path}" if have.kept
            else f"config written to {have.path}")


_NO_RECOVERY_KEY = ("nothing was entered - a paste that did not take; type or paste the "
                    "recovery key again")
_RECOVERY = Wording("Recovery", "carryon init --recover", "recovery", "Nothing was stored.")
_RESTORE_FIRST = ("Restore an earlier copy of the Archive (a git Destination keeps one in its "
                  "history), then run `carryon init --recover` again. Nothing was stored.")


def _ask_recovery_key() -> bytes:
    while True:
        typed = prompting.secret("recovery key", blank=_NO_RECOVERY_KEY)
        try:
            return crypto.parse_recovery_key(typed)
        except crypto.CryptoError as exc:
            print(f"{exc} - try again")


def _recover(asked: Asked, home: Path) -> int:
    if not prompting.available():
        raise SystemExit("--recover needs a terminal, because the recovery key is typed at a "
                         "prompt. Nothing was stored.")
    have = existing(asked, home, _RECOVERY)
    print("Type the recovery key `carryon init` printed when this Archive was made. It is not "
          "echoed.")
    master = _ask_recovery_key()
    spec = have.spec or choosing.choose_destination(destinations.detect_candidates(home))
    dest = destinations.from_spec(spec, home)
    choosing.confirm_recovering(dest)
    master, index = _opened(dest, master)
    seen = states.load(home, spec)
    _refuse_nothing_there(dest, index, seen)
    states.warn_rolled_back(seen, index)
    seen.see(index.revision)
    take_key(have, spec, master, seen, key_file=asked.key_file)
    choosing.report(dest)
    print(f"recovered as {have.machine!r}: this machine opens the Archive again\n"
          f"{config_line(have)}")
    return 0


def _opened(dest: destinations.Destination, master: bytes) -> tuple[bytes, archive.Index]:
    """The Index, opened under the recovery key - asked again until it opens."""
    blob = dest.read(archive.INDEX_KEY)
    if blob is None:
        return master, archive.load_index(dest, master)
    while True:
        try:
            raw = crypto.unseal(blob, master, archive.INDEX_LABEL)
            break
        except crypto.CryptoError:
            print(f"that is not the recovery key for the Archive at {dest.describe()}: its Index "
                  "will not open under it. It may be a key from another `carryon init`, or one "
                  "letter off. Nothing has been stored - type it again, or press Ctrl-D to "
                  "stop.")
            master = _ask_recovery_key()
    index = archive.parse_index(raw)
    print(f"recovery key accepted: it opened the Archive's Index at {dest.describe()}.")
    return master, index


def _refuse_nothing_there(dest: destinations.Destination, index: archive.Index,
                          seen: states.State) -> None:
    removed = states.removal_note(seen, index)
    if removed is not None:
        raise SystemExit(f"refusing to recover: {removed}\n{_RESTORE_FIRST}")
    if not index.absent:
        return
    if archive.occupied(dest):
        raise SystemExit(f"there is no Index at {dest.describe()}, but there are carryon objects "
                         f"there, so the recovery key can't be checked. {_RESTORE_FIRST}")
    raise SystemExit(f"nothing to recover at {dest.describe()}: there is no Archive there to "
                     "prove this recovery key against. Check the spec against the one your "
                     "other machines use (a synced folder may still be syncing). To start a new "
                     "Archive, run `carryon init` without --recover. Nothing was stored.")


_JOINING = Wording("Joining", "carryon init --join CODE", "joining this machine back",
                   "Nothing was stored, and the code is still good.")


def _join(asked: Asked, home: Path, typed: str) -> int:
    """The master key from a pairing blob, which is deleted once it has been proved (ADR-0005)."""
    code = pairing.parse_pairing_code(typed)
    have = existing(asked, home, _JOINING)
    from_config = (f" No --dest was given, so carryon looked at {printable(have.spec or '')!r}, "
                   f"the Destination this machine's config names ({have.path}). If the code is "
                   "for another Archive, edit that file first."
                   if have.kept and asked.dest is None else "")
    spec = have.spec or _join_spec(home)
    dest = destinations.from_spec(spec, home)
    key = archive.pairing_key(code.locator)
    blob = dest.read(key)
    if blob is None:
        raise SystemExit(
            (f"no Archive at {spec!r} - carryon found nothing there at all. Check the spec "
             "against the one `carryon pair` printed on the paired machine; a synced folder "
             "may also still be syncing." if not dest.list(archive.PREFIX + "/") else
             "no pairing blob for that code - mistyped, already used, or never minted. Run "
             "`carryon pair` on a paired machine for a fresh one.") + from_config)
    choosing.confirm_joining(dest)
    payload = _unwrapped(blob, code.secret)
    burnt = dest.delete(key)
    if time.time() - payload.created_at > pairing.PAIRING_TTL_SECONDS:
        raise SystemExit("that pairing code expired (codes live 24 hours) and has now been "
                         "deleted - mint a fresh one with `carryon pair`")
    print(f"pairing code accepted: it unwrapped the key the paired machine left at "
          f"{dest.describe()}.")
    seen = states.load(home, spec)
    states.warn_rolled_back(seen, archive.Index(revision=payload.index_revision))
    seen.see(payload.index_revision)
    take_key(have, spec, payload.master, seen, key_file=asked.key_file)
    choosing.report(dest)
    print(f"paired as {have.machine!r}: this machine now opens the Archive\n{config_line(have)}")
    if not burnt:
        print(f"warning: the pairing blob at {printable(key)} is still in the Archive, so that "
              "code is STILL LIVE until it expires (24 hours) and anyone who has seen it can "
              "join with it. Remove that object by hand, or treat the code as known.")
    return 0


def _join_spec(home: Path) -> str:
    if prompting.available():
        return choosing.choose_destination(destinations.detect_candidates(home))
    raise SystemExit("--join needs --dest: name the Destination the paired machine uses. "
                     f"{_JOINING.unspent}")


def _unwrapped(blob: bytes, secret: str) -> pairing.Payload:
    try:
        raw = crypto.unwrap_key(blob, secret)
    except crypto.CryptoError:
        raise SystemExit("wrong or expired code - the pairing blob would not unwrap under it. "
                         "The blob was left in place, so the right code still works; mint a "
                         "fresh one with `carryon pair` if in doubt.") from None
    return pairing.read_payload(raw)
