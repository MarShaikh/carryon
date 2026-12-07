"""Command line entry point: the parser, and one small function per subcommand.

Every argument is settled by the parser before a subcommand runs. A path is parsed by an
`arguments.PathArg` and text that becomes a name elsewhere by an `arguments.Spelled`, so no
subcommand here normalises, expands or probes a path for itself (`arguments` says why that is
the whole of the design). Subset flags (--agent, --category) are parsed by
`commands.common.subset`, the one parser, so 'all' means the same everywhere (ADR-0010).

Every command asks `Path.home()` for itself rather than a HOME bound at import, so a test can
point any of them at a directory.
"""

import argparse
import getpass
import sys
from collections.abc import Callable, Sequence
from pathlib import Path

from carryon import (
    __version__,
    capture,
    config,
    crypto,
    handover,
    hooks,
    layout,
    resolve,
    setup,
    status,
)
from carryon.adapters import ADAPTERS, is_installed, present
from carryon.arguments import PathArg, Spelled
from carryon.commands import common, init, pair, pull, push
from carryon.destinations import SPEC_FORMS
from carryon.model import CATEGORIES, SETUP_CATEGORIES

Command = Callable[[argparse.Namespace], int]


def cmd_list(_args: argparse.Namespace) -> int:
    """Which agents are here and what would be carried from each, over the EFFECTIVE registry -
    excludes applied, handpicked paths added (ADR-0008) - so it lists what `capture` and `push`
    would write. `present` rather than exists(): a mode-000 agent directory answers the way
    `doctor` does rather than raising."""
    home = Path.home()
    effective = common.effective_adapters(config.load(home), home)
    print("Agents detected on this machine:\n")
    for key, adapter in effective.items():
        installed = key not in ADAPTERS or is_installed(key, home)
        print(f"  [{'x' if installed else ' '}] {key:<20} {adapter.name}")
        listed = [(category, [item.src.split("/")[-1] for item in adapter.items
                              if item.category == category and present(home / item.src)])
                  for category in CATEGORIES] if installed else []
        for category, names in listed:
            if names:
                print(f"        {category:<11} {', '.join(names)}")
    print("\nAll of this is the Setup. `carryon push` encrypts it, along with the History.")
    return 0


def cmd_crypt(args: argparse.Namespace) -> int:
    """Encrypt or decrypt any file with a passphrase.

    The default output beside the input goes through the same door as a named one: it is a path
    nobody typed, and as likely to be a link into somebody else's repository. Both are settled
    BEFORE the passphrase prompt, so a mistyped path is a sentence, not a secret typed twice."""
    src: Path = args.file
    encrypting = args.command == "encrypt"
    named: Path | None = args.out
    alongside = (src.with_suffix(src.suffix + ".enc") if encrypting
                 else src.with_suffix("") if src.suffix == ".enc"
                 else src.with_name(src.name + ".decrypted"))
    dst = named or PathArg("--out", "new file")(str(alongside))
    passphrase = getpass.getpass("passphrase: ")
    if encrypting and passphrase != getpass.getpass("confirm: "):
        raise SystemExit("passphrases do not match")
    if encrypting and not passphrase:
        raise SystemExit("empty passphrase")
    try:
        (crypto.encrypt if encrypting else crypto.decrypt)(src, dst, passphrase)
    except crypto.CryptoError as exc:
        raise SystemExit(f"{args.command} failed: {exc}") from exc
    print(f"{dst}  ({_size_of(dst) / 1024:.0f}K)")
    if encrypting:
        print("The plaintext is still on disk. Delete it when you no longer need it.")
    return 0


def _size_of(path: Path) -> int:
    """A written file's size for its report line: one that vanished since is one wrong number,
    not a traceback out of a command that had done its job."""
    try:
        return path.stat().st_size
    except OSError:
        return 0


def cmd_doctor(_args: argparse.Namespace) -> int:
    """Anything on disk no adapter recognises, over the effective registry: a handpicked path is
    the one entry the user told carryon to carry, so it is never 'unrecognised'."""
    home = Path.home()
    effective = common.effective_adapters(config.load(home), home)
    print(layout.format_report(layout.inspect(home, adapters=effective)))
    return 0


def cmd_capture(args: argparse.Namespace) -> int:
    home = Path.home()
    effective = common.effective_adapters(config.load(home), home)
    agents = common.subset(common.text(args, "agent"), effective, "agent")
    categories = common.subset(common.text(args, "category"), CATEGORIES, "category")
    choice = setup.Choice(effective, frozenset(categories or SETUP_CATEGORIES), agents,
                          verbose=common.flag(args, "verbose"))
    return capture.run(args.out, args.archive, home, choice, apply=common.flag(args, "apply"))


def cmd_init(args: argparse.Namespace) -> int:
    return init.run(args, Path.home())


def cmd_push(args: argparse.Namespace) -> int:
    return push.run(args, Path.home())


def cmd_pull(args: argparse.Namespace) -> int:
    return pull.run(args, Path.home())


def cmd_sync(args: argparse.Namespace) -> int:
    return pull.sync(args, Path.home())


def cmd_pair(args: argparse.Namespace) -> int:
    return pair.run(args, Path.home())


def cmd_status(args: argparse.Namespace) -> int:
    return status.run(args, Path.home())


def cmd_resolve(args: argparse.Namespace) -> int:
    return resolve.run(args, Path.home())


def cmd_handover(args: argparse.Namespace) -> int:
    return handover.run(args, Path.home())


def cmd_hook(args: argparse.Namespace) -> int:
    """What an agent's hook runs (ADR-0019). Never fails the agent."""
    if args.event == "session-start":
        return hooks.session_start(Path.home())
    return hooks.session_end(Path.home())


def cmd_hooks(args: argparse.Namespace) -> int:
    if args.action == "uninstall":
        return hooks.uninstall(args, Path.home())
    return hooks.install(args, Path.home())


def _flags(parser: argparse.ArgumentParser, *names: str) -> None:
    """The flags many subcommands share, each with the help it has everywhere."""
    helps = {"apply": "actually write (default: dry run)",
             "agent": f"subset of: {', '.join(ADAPTERS)}",
             "category": f"subset of: {', '.join(CATEGORIES)}",
             "verbose": "list each file and folder behind the summary"}
    for name in names:
        if name in {"agent", "category"}:
            _ = parser.add_argument(f"--{name}", metavar="A,B", help=helps[name])
        else:
            _ = parser.add_argument(f"--{name}", action="store_true", help=helps[name])


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="carryon",
        description="Carry an AI coding agent's working life between machines: the Setup that "
                    "makes an agent yours, and the History of what you did with it. carryon "
                    "reports what it sees and encrypts what it carries.")
    _ = parser.add_argument("--version", action="version", version=f"carryon {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    def add(name: str, func: Command, helptext: str,
            description: str | None = None) -> argparse.ArgumentParser:
        made = sub.add_parser(name, help=helptext, description=description)
        made.set_defaults(func=func)
        return made

    _ = add("list", cmd_list, "show detected agents and what would be captured")
    _ = add("doctor", cmd_doctor, "check for layout changes: entries no adapter recognises")
    _init(add("init", cmd_init, "set up this machine: Destination, recovery key, config"))
    _flags(add("push", cmd_push, "push this machine's Snapshot, encrypted: the Setup as one "
                                      "sealed object, the History as changed Sessions only"),
           "apply", "agent", "category", "verbose")
    _pull(add("pull", cmd_pull, "lay the Archive down here: union the History, replace the "
                                     "Setup after a backup"))
    _sync(add("sync", cmd_sync, _SYNC[0], _SYNC[1]))
    _flags(add("status", cmd_status, _STATUS[0], _STATUS[1]), "verbose")
    res = add("resolve", cmd_resolve, _RESOLVE[0], _RESOLVE[1])
    _ = res.add_argument("paths", nargs="*", metavar="PATH", type=PathArg("PATH", "file to read"),
                         help="the local memory file, as the pull report named it")
    _flags(res, "apply")
    han = add("handover", cmd_handover, _HANDOVER[0], _HANDOVER[1])
    _ = han.add_argument("source", metavar="FROM", help="codex")
    _ = han.add_argument("target", metavar="TO", help="claude-code")
    _flags(han, "apply", "verbose")
    hks = add("hooks", cmd_hooks, _HOOKS[0], _HOOKS[1])
    _ = hks.add_argument("action", choices=("install", "uninstall"))
    _flags(hks, "apply")
    hok = add("hook", cmd_hook, _HOOK[0], _HOOK[1])
    _ = hok.add_argument("event", choices=("session-end", "session-start"))
    _ = add("pair", cmd_pair, "mint a one-time code that hands another machine the master "
                                   "key, via the Destination")
    _capture(add("capture", cmd_capture, "capture portable state into a directory"))
    for name, helptext in (("encrypt", "encrypt any file before it crosses a network"),
                           ("decrypt", "decrypt a file encrypted by `carryon encrypt`")):
        crypt = add(name, cmd_crypt, helptext)
        _ = crypt.add_argument("file", type=PathArg("FILE", "file to read"))
        _ = crypt.add_argument("--out", type=PathArg("--out", "new file"),
                               help="output path (default: alongside the input)")
    return parser


def _init(ini: argparse.ArgumentParser) -> None:
    # --dest and --machine are spelled here and never expanded: the spec is stored verbatim and
    # expanded against each machine's own home, which keeps one Archive machine-neutral.
    _ = ini.add_argument("--dest", metavar="SPEC", type=Spelled("--dest", optional=True),
                         help=f"the Destination: {SPEC_FORMS}")
    key_from = ini.add_mutually_exclusive_group()
    _ = key_from.add_argument(
        "--join", metavar="CODE",
        help="pairing code from `carryon pair` on an already-paired machine. An existing "
             "config's Destination and name are used, and the file is kept. With no config, or "
             "a config that names no Destination, carryon asks for the Destination in a "
             "terminal, and scripts pass --dest")
    _ = key_from.add_argument(
        "--recover", action="store_true",
        help="come back into an Archive with its recovery key, when no paired machine is left "
             "to pair from: carryon asks for it at a prompt, never as an argument, and keeps it "
             "only once it has opened the Archive's Index")
    _ = ini.add_argument("--machine", metavar="NAME", type=Spelled("--machine", optional=True),
                         help="this machine's name in the Archive (default: hostname)")
    _ = ini.add_argument(
        "--key-file", action="store_true",
        help="keep the master key in ~/.carryon/master.key (mode 0600) rather than the OS "
             "keychain, for a machine with no keyring, such as a server. Later commands find "
             "the file on their own")


def _pull(pul: argparse.ArgumentParser) -> None:
    _ = pul.add_argument("--apply", action="store_true",
                         help="actually write (default: dry run, shows the plan)")
    _ = pul.add_argument(
        "--map", action="append", default=[], metavar="OLD=NEW", type=Spelled("--map"),
        help="rewrite a path outside $HOME on the way in - both sides absolute, no '~'. "
             "Repeatable; longest OLD wins. It is a plain substring replace over every value in "
             "every restored Transcript and over the restored Setup, so it is refused unless it "
             "names paths")
    _ = pul.add_argument("--force", action="store_true",
                         help="write through externally owned paths (dotfiles symlinks) instead "
                              "of skipping them")
    _flags(pul, "category")
    _ = pul.add_argument("--verbose", action="store_true",
                         help="list each Session and file as it lands")


def _sync(syn: argparse.ArgumentParser) -> None:
    _ = syn.add_argument("--apply", action="store_true",
                         help="actually carry both halves (default: dry run)")
    _ = syn.add_argument("--category", metavar="A,B",
                         help=f"subset of: {', '.join(CATEGORIES)}, or all (default: history)")
    _flags(syn, "verbose")


def _capture(cap: argparse.ArgumentParser) -> None:
    _ = cap.add_argument("--out", required=True, type=PathArg("--out", "dir to make"),
                         help="destination directory")
    _flags(cap, "apply", "agent", "category")
    _ = cap.add_argument("--archive", metavar="FILE.tar.gz",
                         type=PathArg("--archive", "file to make"),
                         help="also pack the Setup into a single file")
    _flags(cap, "verbose")


# (help, description) for the subcommands whose description is a paragraph.
_SYNC = (
    "carry the History both ways: pull what the Archive has, then push what it lacks",
    ("Pull first, then push, in one pass: pushing first would leave the Archive a round stale, so "
    "the order is fixed. By default only the History moves; widening it is something you type "
    "(--category all). What sync does not do: a Session extended on two machines at once is "
    "never merged - the pull half keeps the local copy and files the Archive's under "
    "~/.carryon/conflicts/, the push half skips it as divergent, and running sync again changes "
    "nothing until a person decides."))
_STATUS = (
    ("say what is out of step with the Archive, and which command closes it; reads only, moves "
    "nothing"),
    ("Compare this machine with the Archive's Index and say what to push, what to pull, and what "
    "is filed and waiting, each with the command that closes it. It downloads no object and "
    "moves nothing, so its answers are advice: the push or pull it suggests still makes its own "
    "checks. Exits 0 whenever it could answer."))
_RESOLVE = (
    ("end a divergence in per-project memory once you have merged the Archive's filed copy by "
    "hand"),
    ("A pull that finds a memory file changed on both machines keeps the local copy and files "
    "the Archive's under ~/.carryon/conflicts/<project>/. Merge it into the local copy, then "
    "resolve that path: the filed copy becomes the file's Base, so the next push carries your "
    "merge. With no paths, lists what is filed. Sessions have no Base and cannot be resolved "
    "this way."))
_HANDOVER = (
    "carry Codex Sessions over to Claude Code on this machine",
    ("Each Codex Session becomes a new Claude Code Session holding the conversation, which "
    "`claude --resume` opens. Tool calls become one-line notes and Codex's encrypted reasoning "
    "stays behind. The Codex Sessions are only read, and a Session already handed over is left "
    "as it is. For Claude Code to Codex, use Codex's own /import."))
_HOOKS = (
    "opt in to pushing the History whenever a Claude Code session ends",
    ("Adds two hooks to ~/.claude/settings.json, keeping every other setting and hook. When a "
    "session ends, the History is pushed in the background; the Setup is never pushed and "
    "nothing is ever pulled. When a session starts, one line says if something is waiting to "
    "pull. The Setup carries settings.json, so pushing it turns the hooks on, or off, on your "
    "other machines too."))
_HOOK = (
    "what an agent's session hook runs; installed by `carryon hooks install`",
    ("session-end starts a push of the History in the background and returns at once. "
    "session-start prints one line for the person if the last session end found something "
    "waiting, without touching the network. Both always exit 0, and say what went wrong only "
    "in ~/.carryon/hook.log and `carryon status`."))


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    func: Command = args.func
    return func(args)


if __name__ == "__main__":
    sys.exit(main())
