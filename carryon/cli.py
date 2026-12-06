"""Command line entry point.

Argument normalisation runs upstream of every guard in this package, which is
why it is a chokepoint rather than a convenience. A path mangled here defeats
guards that are themselves correct: `cmd_capture` called
`.expanduser().resolve()` on `--out` and `--archive`, and `resolve()` follows
a symlink - so `external.write_owned`, the one function in carryon that puts
content at a path carryon does not own, was handed a path that was no longer
the one the user typed. It asked its ownership question about the link's
TARGET and answered correctly about the wrong path, which is round seven's
lesson arriving in the one place round seven did not look.

So every path-valued argument goes through `_named_path` and no subcommand
normalises anything for itself. What that function does, in order, is the
whole of the design:

  the spelling   an argument that is empty, blank or holds a NUL is not a
                 path, and neither is one this machine will not answer about.
                 `--out ''` is `Path('')`, whose `resolve()` is the working
                 directory - it captured a plaintext Setup into this project's
                 own tree while the fix was being written. A NUL was a
                 ValueError, and not even the same ValueError on the two
                 interpreters carryon must pass.
  the expansion  '~' against the home this command is running under, never
                 `$HOME` from the environment and never `resolve()`. Expanding
                 is what the user asked for; resolving is answering about a
                 different path than the one they named.
  the use        whether it can be used for what the subcommand needs - a
                 directory to capture into, a file to write, one to read - and
                 whether something else already holds the name. `external`
                 answers that half, in `external`'s own words.

The ownership question here does NOT replace the one at the write. Two things
are true at once: the answer about a name is only true until the next syscall
(ADR-0009), so `write_owned` still asks on the descriptor; and `--out` names
the ROOT every later question is asked FROM, which no walk downward from that
root can ever see. If the door does not ask about the root, nothing does.

The other half is the enumeration. Every argument of every subcommand is
either path-valued and goes through `_named_path`, or becomes a filesystem
name somewhere else and takes the string half here while the one function that
owns its meaning settles the rest (a Destination spec is stored verbatim and
expanded per machine, so expanding it here would stop the Archive being
machine-neutral), or has a door of its own. tests/test_cli_arguments.py holds
that table and reads it off the parser, so an argument added to a subcommand
fails a test until somebody has said which door settles it.
"""

from __future__ import annotations

import argparse
import errno
import getpass
import os
import pathlib
import stat
import sys

from . import (__version__, capture, config, crypto, external, handover,
               hooks, layout, resolve, status, sync)
# No HOME here on purpose: it is bound at import in adapters/__init__, and
# every command below asks pathlib.Path.home() for itself instead.
from .adapters import ADAPTERS, CATEGORIES, is_installed
from .adapters import present as adapters_present
from .destinations import SPEC_FORMS
from .destinations.base import printable


# Subset flags (--agent, --category) are parsed by sync._subset, the one
# parser. A near-twin lived here and the two disagreed about what 'all'
# expands to - the full set including history, which capture rightly
# refuses - so `capture --category all` raised over a category the user
# never typed while push accepted the same flag. One question, one answer
# (ADR-0010); the parser's own docstring carries the rest.


# --- the door every path-valued argument goes through ------------------------

# What a subcommand needs the path FOR. The question is not "is this a valid
# path" - every one of these is a legal name - but "can this be used for what
# the command is about to do", which has a different answer per argument and
# is the reason one flag's refusal cannot be another's.
DIR_TO_MAKE = "a directory carryon captures into"
FILE_TO_MAKE = "a file carryon writes"
NEW_FILE = "a file carryon creates without replacing one"
FILE_TO_READ = "a file carryon reads"

_ABSENT, _DIR, _FILE, _OTHER, _UNANSWERED = (
    "absent", "dir", "file", "other", "unanswered")


def _why(exc) -> str:
    return getattr(exc, "strerror", None) or str(exc)


def _refuse(flag, value, why):
    """A refusal naming the argument and the spelling the user gave it.

    `repr` of the value, the way `sync._parse_maps` already names a bad
    `--map`: the difference between an empty argument and a missing one, or
    between a path and a path with a trailing space, is invisible otherwise -
    and these refusals exist to tell somebody which of the things they typed
    was wrong. Through `printable` because a name may hold a newline or the
    ESC that starts a CSI sequence, and the sentence is the whole output.
    """
    raise SystemExit(f"{flag} {printable(repr(str(value)))}: {why}")


def _spelling(value, flag: str) -> str:
    """The argument as text carryon can put in a name, or SystemExit.

    The half of the door that touches no filesystem, and the WHOLE of it for
    an argument that becomes a name somewhere else - a Destination spec, a
    machine name, a `--map` rule. Those must not be expanded here (a spec is
    stored verbatim and expanded against each machine's own home, which is
    what keeps an Archive machine-neutral), but a NUL in one is admitted at
    exit 0 today and surfaces as a ValueError from a syscall several commands
    later, with nothing left to connect it to the argument that caused it.
    """
    if not isinstance(value, str):
        _refuse(flag, value, "that is not text")
    if not value.strip():
        _refuse(flag, value, "an empty argument names nothing. Leave the flag "
                             "out, or give it a value")
    if "\x00" in value:
        _refuse(flag, value, "a NUL cannot be part of a name, and no "
                             "filesystem will take one. Python answers it "
                             "with a ValueError whose text is not even the "
                             "same on two interpreters, so carryon says it "
                             "here instead")
    return value


def _expanded(text: str, flag: str, home) -> pathlib.Path:
    """'~' against the home this command is running under.

    Never `os.path.expanduser`, which reads `$HOME` from the environment: the
    rest of this package expands against the home it was handed
    (`destinations._expand` says so in as many words), a command running over
    a different home would disagree with itself, and a test could not point
    the two anywhere.

    A leading '~' that is not this machine's home is refused rather than left
    alone. `Path('~alice/x')` is a RELATIVE path - it lands under the working
    directory, which is nobody's home at all.
    """
    if text == "~":
        return pathlib.Path(home)
    if text.startswith("~/"):
        # lstrip, because `Path('/home/me') / '/etc'` is `/etc`: a '~//etc'
        # would otherwise expand to somewhere outside the home it names.
        return pathlib.Path(home) / text[2:].lstrip("/")
    if text.startswith("~"):
        _refuse(flag, text, "carryon expands '~' against this machine's home "
                            "and knows no other one; spell the path out")
    return pathlib.Path(text)


def _absolute(path: pathlib.Path, flag: str) -> pathlib.Path:
    """The same path, against the working directory if it is relative.

    Absolute, not resolved - which is the whole subject of this module.
    `resolve()` also made a path absolute, and every report line and every
    ownership question downstream took its answer, so the two got confused
    for each other. This does the half the user asked for.
    """
    if path.is_absolute():
        return path
    try:
        return pathlib.Path.cwd() / path
    except OSError as exc:
        _refuse(flag, path, "that is a relative path and this machine will "
                            f"not say where it is standing ({_why(exc)})")


def _shape(path, follow: bool) -> tuple:
    """(kind, why) for one name - never an exception.

    `os.stat` rather than `Path.exists()`, for the reason layout.py's own
    walk gives: exists() swallows exactly four errnos and raises every other
    one, EACCES included, so "this machine will not answer about that path"
    arrives as a traceback rather than as an answer.

    `follow` is the difference between a parent and a leaf. A parent
    directory reached through a link is ordinary - `/tmp` is one on macOS -
    so the parent question follows. A leaf is asked about as itself, because
    what stands AT the name is the question.
    """
    try:
        info = os.stat(str(path)) if follow else os.lstat(str(path))
    except OSError as exc:
        if exc.errno in (errno.ENOENT, errno.ENOTDIR):
            return _ABSENT, ""
        return _UNANSWERED, f"this machine would not look at it ({_why(exc)})"
    except ValueError as exc:
        return _UNANSWERED, f"this machine would not look at it ({exc})"
    if stat.S_ISDIR(info.st_mode):
        return _DIR, ""
    if stat.S_ISREG(info.st_mode):
        return _FILE, ""
    return _OTHER, ""


def _size_of(path) -> int:
    """A file's size for a report line, or 0.

    The line says how big what was just written is. A file that vanished
    between the write and the report is worth one wrong number, not a
    traceback out of a command that had already done its job.
    """
    try:
        return path.stat().st_size
    except OSError:
        return 0


def _named_path(value, flag: str, want: str, home) -> pathlib.Path:
    """The path `flag` names, having answered whether it can be used for
    `want`. SystemExit with a sentence when it cannot, None when the argument
    was not given.

    The one place in carryon where a command-line argument becomes a path.
    Every subcommand takes its paths from here, and none of them expands,
    resolves or probes one of its own - which tests/test_cli_arguments.py
    enforces over this module's syntax tree, because a rule written down in
    one function and trusted to every caller is exactly what the last seven
    rounds each found one caller short of.

    The ownership question is `external.owner_of` asked from the HOME this
    command is running under, which is the one thing this function knows that
    the writer cannot: `owner_of` walks down from the root it is given, a root
    is not its own ancestor, and `--out` is the root every later question is
    asked from. A link at or above `--out` is invisible to every guard
    downstream of it.

    It used to be asked from the path's own parent, which answered about the
    leaf and about nothing above it - so `--out ~/backups` was refused with
    the link named and `--out ~/backups/today` wrote a whole plaintext Setup
    into the repository behind it, at exit 0, with nothing in the report about
    a link. That is one rule drawn in two places at once: the leaf refused as
    if the user had not chosen the path, the parent accepted as if they had.

    $HOME is where it is drawn now, and neither of the obvious alternatives
    works. Walking the chain from the filesystem root refuses `--out /tmp/x`
    on every mac, where /tmp and /var are both symlinks - `_shape` says a
    parent reached through a link is ordinary for exactly that reason.
    Accepting the whole chain gives ADR-0007 up on the one argument that
    writes a plaintext Setup with no Destination and no key in front of it.
    $HOME is where the tools ADR-0007 is about put their links - stow,
    chezmoi, yadm, a bare checkout - and it is the root `external.plan`
    already asks the restore leg's copy of this question from, so the two legs
    now answer it the same way. Outside $HOME `owner_of` judges the named path
    alone, which is what this call did before and what keeps a tmp directory
    usable.

    The cost is real and it is the same cost the leaf check already charged: a
    user whose ~/Dropbox is itself a symlink has to spell out where it points,
    or point `--out` somewhere else. A Destination is exempt from this and
    stays exempt (ADR-0009, "a Destination is often ~/Dropbox, which is quite
    reasonably a link") - it is not a path argument, carryon never writes
    through it with an ownership question of its own, and its spec is stored
    verbatim rather than expanded here.

    None rather than a refusal for an argument nobody passed, so the caller
    needs no `if` around the call - an `if args.archive` before the door is
    the shape that lets the next argument past it.
    """
    if value is None:
        return None
    path = _absolute(_expanded(_spelling(value, flag), flag, home), flag)

    if want == FILE_TO_READ:
        # Follows a link: ADR-0007 says carryon reads through an externally
        # owned path happily. It is the writing that defers.
        kind, why = _shape(path, follow=True)
        if kind == _ABSENT:
            _refuse(flag, path, "no such file")
        if kind == _UNANSWERED:
            _refuse(flag, path, why)
        if kind != _FILE:
            _refuse(flag, path, "that is not an ordinary file, and carryon "
                                "reads one of those")
        return path

    if path.name in ("", ".."):
        # `resolve()` used to collapse these into a real name, which is the
        # one thing it did that was worth having. A write argument has to name
        # its own last component: what `--out` makes is named after it, and so
        # is every member of the .tar.gz `--archive` packs - `--out ..` put
        # '../claude/settings.json' inside a tar carryon produced, which is a
        # tar that writes outside wherever it is unpacked.
        _refuse(flag, path, "that has no last component of its own - a path "
                            "ending at the filesystem root or at '..' leaves "
                            "carryon nothing to name, and what it writes is "
                            "named after one")

    kind, why = _shape(path.parent, follow=True)
    if kind == _ABSENT:
        _refuse(flag, path,
                f"the directory {printable(str(path.parent))} does not exist. "
                "carryon makes the last component of a path it is given, "
                "never the ones above it - a mistyped directory should be a "
                "sentence rather than a tree of new directories")
    if kind == _UNANSWERED:
        _refuse(flag, path, why)
    if kind != _DIR:
        _refuse(flag, path, "something that is not a directory stands at "
                            f"{printable(str(path.parent))}")

    status, owner = external.owner_of(path, pathlib.Path(home))
    if status == external.EXTERNALLY_OWNED:
        _refuse(flag, path, external.refusal(owner))

    kind, _why_leaf = _shape(path, follow=False)
    if want == DIR_TO_MAKE and kind not in (_ABSENT, _DIR):
        _refuse(flag, path, "something that is not a directory stands there, "
                            "and this argument names a directory carryon "
                            "writes a Setup into")
    if want == FILE_TO_MAKE and kind == _DIR:
        _refuse(flag, path, "a directory stands there, and this argument "
                            "names a file")
    if want == NEW_FILE and kind != _ABSENT:
        _refuse(flag, path, "that exists already, and carryon will not write "
                            "over it - remove it, or name another with --out")
    return path


def cmd_list(args) -> int:
    """Show which agents are here and what would be carried from each.

    Both halves of cmd_capture's docstring, because this command's help text
    is "show detected agents and what would be captured" and it had only the
    first. It passes the home explicitly, and it reads the EFFECTIVE registry
    - excludes applied, handpicked paths added (ADR-0008) - so what it lists
    is what `capture` and `push` would actually write. Reading the raw
    registry instead described a different Setup from the one carryon
    produces: a file the user had excluded was listed as carried, and a path
    they carry by hand was missing from the listing entirely.

    `present` rather than a bare exists(): a mode-000 agent directory is a
    PermissionError out of the second of those two calls, and this command
    should answer the same way `doctor` does (adapters.present).
    """
    home = pathlib.Path.home()
    effective = sync._effective_adapters(config.load(home), home)
    print("Agents detected on this machine:\n")
    for key, adapter in effective.items():
        installed = key not in ADAPTERS or is_installed(key, home)
        print(f"  [{'x' if installed else ' '}] {key:<20} {adapter.name}")
        if not installed:
            continue
        for category in CATEGORIES:
            names = [item.src.split("/")[-1] for item in adapter.items
                     if item.category == category
                     and adapters_present(home / item.src)]
            if names:
                print(f"        {category:<11} {', '.join(names)}")
    print("\nAll of this is the Setup. `carryon push` encrypts it, along with "
          "the History.")
    return 0


def cmd_crypt(args) -> int:
    """Encrypt or decrypt any file with a passphrase.

    Both paths come from the door, the derived one included: a default output
    beside the input is a path nobody typed, and it is every bit as likely to
    be a link into a repository somebody else manages. It used to be a bare
    `dst.exists()`, which answers False for a DANGLING link - so `--out` at
    one created the file at the other end, through openssl, which follows a
    link like everything else does.

    Both are settled BEFORE the passphrase prompt. A user who typed the path
    wrong should be told which argument was wrong, not asked to type a secret
    twice and then told the file was never there.
    """
    home = pathlib.Path.home()
    src = _named_path(args.file, "FILE", FILE_TO_READ, home)
    encrypting = args.command == "encrypt"
    named = _named_path(args.out, "--out", NEW_FILE, home)
    dst = named if named is not None else _named_path(
        str(_alongside(src, encrypting)), "--out", NEW_FILE, home)

    passphrase = getpass.getpass("passphrase: ")
    if encrypting:
        if passphrase != getpass.getpass("confirm: "):
            raise SystemExit("passphrases do not match")
        if not passphrase:
            raise SystemExit("empty passphrase")

    try:
        (crypto.encrypt if encrypting else crypto.decrypt)(src, dst, passphrase)
    except crypto.CryptoError as exc:
        raise SystemExit(f"{args.command} failed: {exc}")

    print(f"{dst}  ({_size_of(dst)/1024:.0f}K)")
    if encrypting:
        print("The plaintext is still on disk. Delete it when you no longer need it.")
    return 0


def _alongside(src: pathlib.Path, encrypting: bool) -> pathlib.Path:
    """Where the output goes when the user named no `--out`."""
    if encrypting:
        return src.with_suffix(src.suffix + ".enc")
    return _strip_enc(src)


def _strip_enc(path: pathlib.Path) -> pathlib.Path:
    return path.with_suffix("") if path.suffix == ".enc" else path.with_name(
        path.name + ".decrypted")


def cmd_doctor(args) -> int:
    """Report anything on disk this tool does not recognise.

    Passes the home directory explicitly, the way cmd_push, cmd_pull and
    cmd_capture do. It was left to layout.inspect's default before, which is
    bound at import in adapters/__init__ and so cannot be pointed anywhere
    else - which meant the one command whose whole job is to describe this
    machine's agent directories was the one command no test could point at a
    directory. cmd_capture's docstring names this exact shape, one command
    over, after it had been fixed there.

    And over the effective registry, which is the other half of that same
    docstring. `doctor` calls an entry no adapter declares "unrecognised" and
    then prints "Nothing unrecognised is ever captured" - which is false of a
    handpicked path (ADR-0008), the one kind of entry the user has explicitly
    told carryon to carry. This is the command someone runs to find out
    whether something is wrong; it has to describe the Setup this machine
    actually produces.
    """
    home = pathlib.Path.home()
    effective = sync._effective_adapters(config.load(home), home)
    with sync._swapped_registry(effective):
        print(layout.format_report(layout.inspect(home)))
    return 0


def cmd_init(args) -> int:
    """Set this machine up, having spelled its two text arguments.

    Neither is a path carryon opens, and neither may be expanded here: the
    Destination spec is written to config.json verbatim and expanded against
    each machine's own home at use time (destinations._expand), which is what
    lets one Archive be shared by machines whose homes are `/Users/you` and
    `/home/you`. What the string half catches is a name no filesystem will
    take - a NUL in `--dest` or `--machine` was stored happily and surfaced
    as a ValueError out of a `push` two commands later.
    """
    args.dest = _spelling(args.dest, "--dest") if args.dest else args.dest
    args.machine = (_spelling(args.machine, "--machine") if args.machine
                    else args.machine)
    return sync.init(args, pathlib.Path.home())


def cmd_push(args) -> int:
    return sync.push(args, pathlib.Path.home())


def cmd_pull(args) -> int:
    """Lay the Archive down here.

    What a `--map` MEANS is settled in sync._parse_maps rather than here,
    which is the one function every pull takes its maps from - before the
    Destination is opened and before a byte of History is read, because the
    rewrite it drives runs inside the loop that writes and a refusal from
    there would land on a $HOME that is already half re-keyed. It was asked
    here instead, so `sync.pull` called any other way - by this project's own
    suites, or by whatever command pulls next - never asked it at all.

    The string half is asked here and is not a second door: `_parse_maps`
    settles what a usable map SET is, and this settles what a usable
    ARGUMENT is, which is the same question every other argument of every
    other subcommand takes. A `--map` holding a NUL passes rekey.map_refusal
    (both sides are absolute, neither is prose) and is then substituted into
    the text of every restored Transcript.
    """
    args.map = [_spelling(raw, "--map") for raw in args.map]
    return sync.pull(args, pathlib.Path.home())


def cmd_resolve(args) -> int:
    """End a filed divergence in per-project memory (ADR-0002, amendment of
    2026-10-17). Each path names a memory file on this machine, and
    resolve.run matches it against what discovery found there."""
    home = pathlib.Path.home()
    args.paths = [_named_path(raw, "PATH", FILE_TO_READ, home)
                  for raw in args.paths]
    return resolve.run(args, home)


def cmd_handover(args) -> int:
    return handover.run(args, pathlib.Path.home())


def cmd_hook(args) -> int:
    """What an agent's hook runs (ADR-0019). Never fails the agent."""
    if args.event == "session-start":
        return hooks.session_start(pathlib.Path.home())
    return hooks.session_end(pathlib.Path.home())


def cmd_hooks(args) -> int:
    if args.action == "uninstall":
        return hooks.uninstall(args, pathlib.Path.home())
    return hooks.install(args, pathlib.Path.home())


def cmd_pair(args) -> int:
    return sync.pair(args, pathlib.Path.home())


def cmd_sync(args) -> int:
    return sync.sync(args, pathlib.Path.home())


def cmd_status(args) -> int:
    return status.run(args, pathlib.Path.home())


def cmd_capture(args) -> int:
    """Capture into a directory, with no Destination and no key involved.

    Both paths are settled at the door before anything else happens - before
    the config is read and before the registry is swapped - because a wrong
    path should be a sentence rather than three printed lines and then a
    NotADirectoryError. They used to be `.expanduser().resolve()` here, which
    is this round's whole subject: `resolve()` follows a symlink, so `--out <a
    link into a dotfiles repo>` filled that repo at exit 0 and `--archive <a
    link>` overwrote the file at the other end, with the guard for both
    present, correct and asked about the target instead of the name.

    Passes the home directory explicitly, the way cmd_push and cmd_pull do.
    It was left to capture.run's default before, which is bound at import and
    so cannot be pointed anywhere else - which meant the one command that
    writes a plaintext Setup straight to a path the user names was the one
    command no test could drive over a synthetic home.

    And it captures from the same registry `push` captures from: excludes
    applied, handpicked paths added (ADR-0008). This command read no config at
    all, so the two described different Setups - a file the user had excluded
    was left out of the Archive and written in the clear here, under a scan
    verdict that cannot see an opaque token, while a path the user carries by
    hand was in the Archive and missing from this directory. The registry is
    swapped in place because the engine reads it as a module global and knows
    about no caller (sync's docstring says why).
    """
    home = pathlib.Path.home()
    out = _named_path(args.out, "--out", DIR_TO_MAKE, home)
    archive = _named_path(args.archive, "--archive", FILE_TO_MAKE, home)
    cfg = config.load(home)
    with sync._swapped_registry(sync._effective_adapters(cfg, home)):
        # None means every category capture takes (the Setup ones - the
        # engine refuses history by name), which is exactly why 'all' maps
        # to None in the parser: `capture --category all` captures a whole
        # Setup instead of raising over a category the user never typed.
        agents = sync._subset(args.agent, ADAPTERS, "agent")
        categories = sync._subset(args.category, CATEGORIES, "category")
        code, _ = capture.run(
            out=out,
            dry=not args.apply,
            want_agents=agents,
            want_categories=categories,
            home=home,
            archive=archive,
            verbose=args.verbose,
        )
    return code


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="carryon",
        # What a Setup carries is scanned against the credential shapes carryon
        # knows and bounded in what it may read (ADR-0008); neither proves it
        # holds no secret, since a random token matches no rule. So this claims
        # nothing about the content and states the one thing that is true of
        # every byte carryon publishes: it is sealed (ADR-0014).
        description="Carry an AI coding agent's working life between "
                    "machines: the Setup that makes an agent yours, and the "
                    "History of what you did with it. carryon reports what it "
                    "sees and encrypts what it carries.")
    parser.add_argument("--version", action="version",
                        version=f"carryon {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    listing = sub.add_parser("list", help="show detected agents and what would be captured")
    listing.set_defaults(func=cmd_list)

    doctor = sub.add_parser(
        "doctor",
        help="check for layout changes: entries no adapter recognises")
    doctor.set_defaults(func=cmd_doctor)

    ini = sub.add_parser(
        "init", help="set up this machine: Destination, recovery key, config")
    ini.add_argument("--dest", metavar="SPEC",
                     help=f"the Destination: {SPEC_FORMS}")
    key_from = ini.add_mutually_exclusive_group()
    key_from.add_argument("--join", metavar="CODE",
                          help="pairing code from `carryon pair` on an "
                               "already-paired machine. An existing config's "
                               "Destination and name are used, and the file "
                               "is kept. With no config, or a config that "
                               "names no Destination, carryon asks for the "
                               "Destination in a terminal, and scripts pass "
                               "--dest")
    key_from.add_argument("--recover", action="store_true",
                          help="come back into an Archive with its recovery "
                               "key, when no paired machine is left to pair "
                               "from: carryon asks for it at a prompt, never "
                               "as an argument, and keeps it only once it "
                               "has opened the Archive's Index")
    ini.add_argument("--machine", metavar="NAME",
                     help="this machine's name in the Archive (default: hostname)")
    ini.add_argument("--key-file", action="store_true",
                     help="keep the master key in ~/.carryon/master.key "
                          "(mode 0600) rather than the OS keychain, for a "
                          "machine with no keyring, such as a server. Later "
                          "commands find the file on their own")
    ini.set_defaults(func=cmd_init)

    pus = sub.add_parser(
        "push", help="push this machine's Snapshot, encrypted: the Setup "
                     "as one sealed object, the History as changed Sessions "
                     "only")
    pus.add_argument("--apply", action="store_true",
                     help="actually push (default: dry run)")
    pus.add_argument("--agent", metavar="A,B",
                     help=f"subset of: {', '.join(ADAPTERS)}")
    pus.add_argument("--category", metavar="A,B",
                     help=f"subset of: {', '.join(CATEGORIES)}")
    pus.add_argument("--verbose", action="store_true",
                     help="list each file and folder behind the summary")
    pus.set_defaults(func=cmd_push)

    pul = sub.add_parser(
        "pull", help="lay the Archive down here: union the History, "
                     "replace the Setup after a backup")
    pul.add_argument("--apply", action="store_true",
                     help="actually write (default: dry run, shows the plan)")
    pul.add_argument("--map", action="append", default=[], metavar="OLD=NEW",
                     help="rewrite a path outside $HOME on the way in - both "
                          "sides absolute, no '~'. Repeatable; longest OLD "
                          "wins. It is a plain substring replace over every "
                          "value in every restored Transcript and over the "
                          "restored Setup, so it is refused unless it names "
                          "paths")
    pul.add_argument("--force", action="store_true",
                     help="write through externally owned paths "
                          "(dotfiles symlinks) instead of skipping them")
    pul.add_argument("--category", metavar="A,B",
                     help=f"subset of: {', '.join(CATEGORIES)}")
    pul.add_argument("--verbose", action="store_true",
                     help="list each Session and file as it lands")
    pul.set_defaults(func=cmd_pull)

    syn = sub.add_parser(
        "sync",
        help="carry the History both ways: pull what the Archive has, "
             "then push what it lacks",
        # What it does NOT do belongs in the help (ADR-0012): a command
        # called sync that quietly fails to converge is worse than none.
        description="Pull first, then push, in one pass: pushing first "
                    "would leave the Archive a round stale, so the order "
                    "is fixed. By default only the History moves; widening "
                    "it is something you type (--category all). What sync "
                    "does not do: a Session extended on two machines at "
                    "once is never merged - the pull half keeps the local "
                    "copy and files the Archive's under "
                    "~/.carryon/conflicts/, the push half skips it as "
                    "divergent, and running sync again changes nothing "
                    "until a person decides.")
    syn.add_argument("--apply", action="store_true",
                     help="actually carry both halves (default: dry run)")
    syn.add_argument("--category", metavar="A,B",
                     help=f"subset of: {', '.join(CATEGORIES)}, or all "
                          "(default: history)")
    syn.add_argument("--verbose", action="store_true",
                     help="list each file and folder behind the summary")
    syn.set_defaults(func=cmd_sync)

    sta = sub.add_parser(
        "status",
        help="say what is out of step with the Archive, and which command "
             "closes it; reads only, moves nothing",
        description="Compare this machine with the Archive's Index and say "
                    "what to push, what to pull, and what is filed and "
                    "waiting, each with the command that closes it. It "
                    "downloads no object and moves nothing, so its answers "
                    "are advice: the push or pull it suggests still makes "
                    "its own checks. Exits 0 whenever it could answer.")
    sta.add_argument("--verbose", action="store_true",
                     help="list each Session, project and filed copy "
                          "behind the counts")
    sta.set_defaults(func=cmd_status)

    res = sub.add_parser(
        "resolve",
        help="end a divergence in per-project memory once you have merged "
             "the Archive's filed copy by hand",
        description="A pull that finds a memory file changed on both "
                    "machines keeps the local copy and files the Archive's "
                    "under ~/.carryon/conflicts/<project>/. Merge it into "
                    "the local copy, then resolve that path: the filed copy "
                    "becomes the file's Base, so the next push carries your "
                    "merge. With no paths, lists what is filed. Sessions "
                    "have no Base and cannot be resolved this way.")
    res.add_argument("paths", nargs="*", metavar="PATH",
                     help="the local memory file, as the pull report named it")
    res.add_argument("--apply", action="store_true",
                     help="actually resolve (default: dry run)")
    res.set_defaults(func=cmd_resolve)

    han = sub.add_parser(
        "handover",
        help="carry Codex Sessions over to Claude Code on this machine",
        description="Each Codex Session becomes a new Claude Code Session "
                    "holding the conversation, which `claude --resume` "
                    "opens. Tool calls become one-line notes and Codex's "
                    "encrypted reasoning stays behind. The Codex Sessions "
                    "are only read, and a Session already handed over is "
                    "left as it is. For Claude Code to Codex, use Codex's "
                    "own /import.")
    han.add_argument("source", metavar="FROM", help="codex")
    han.add_argument("target", metavar="TO", help="claude-code")
    han.add_argument("--apply", action="store_true",
                     help="actually write (default: dry run)")
    han.add_argument("--verbose", action="store_true",
                     help="list each Session and where it lands")
    han.set_defaults(func=cmd_handover)

    hks = sub.add_parser(
        "hooks",
        help="opt in to pushing the History whenever a Claude Code session "
             "ends",
        description="Adds two hooks to ~/.claude/settings.json, keeping "
                    "every other setting and hook. When a session ends, the "
                    "History is pushed in the background; the Setup is "
                    "never pushed and nothing is ever pulled. When a "
                    "session starts, one line says if something is waiting "
                    "to pull. The Setup carries settings.json, so pushing "
                    "it turns the hooks on, or off, on your other machines "
                    "too.")
    hks.add_argument("action", choices=("install", "uninstall"))
    hks.add_argument("--apply", action="store_true",
                     help="actually write (default: dry run)")
    hks.set_defaults(func=cmd_hooks)

    hok = sub.add_parser(
        "hook",
        help="what an agent's session hook runs; installed by "
             "`carryon hooks install`",
        description="session-end starts a push of the History in the "
                    "background and returns at once. session-start prints "
                    "one line for the person if the last session end found "
                    "something waiting, without touching the network. Both "
                    "always exit 0, and say what went wrong only in "
                    "~/.carryon/hook.log and `carryon status`.")
    hok.add_argument("event", choices=("session-end", "session-start"))
    hok.set_defaults(func=cmd_hook)

    par = sub.add_parser(
        "pair", help="mint a one-time code that hands another machine the "
                     "master key, via the Destination")
    par.set_defaults(func=cmd_pair)

    cap = sub.add_parser("capture", help="capture portable state into a directory")
    cap.add_argument("--out", required=True, help="destination directory")
    cap.add_argument("--apply", action="store_true",
                     help="actually write (default: dry run)")
    cap.add_argument("--agent", metavar="A,B",
                     help=f"subset of: {', '.join(ADAPTERS)}")
    cap.add_argument("--category", metavar="A,B",
                     help=f"subset of: {', '.join(CATEGORIES)}")
    cap.add_argument("--archive", metavar="FILE.tar.gz",
                     help="also pack the Setup into a single file")
    cap.add_argument("--verbose", action="store_true",
                     help="list each file and folder behind the summary")
    cap.set_defaults(func=cmd_capture)

    for name, helptext in (
        ("encrypt", "encrypt any file before it crosses a network"),
        ("decrypt", "decrypt a file encrypted by `carryon encrypt`"),
    ):
        crypt = sub.add_parser(name, help=helptext)
        crypt.add_argument("file")
        crypt.add_argument("--out", help="output path (default: alongside the input)")
        crypt.set_defaults(func=cmd_crypt)

    return parser


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
