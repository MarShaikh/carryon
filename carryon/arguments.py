"""The door every argument of the command line goes through: argparse `type=` converters.

Argument normalisation runs upstream of every guard in this package, which is
why it is a chokepoint rather than a convenience. A path mangled here defeats
guards that are themselves correct: `cmd_capture` called
`.expanduser().resolve()` on `--out` and `--archive`, and `resolve()` follows
a symlink - so `fs.write_owned`, the one function in carryon that puts
content at a path carryon does not own, was handed a path that was no longer
the one the user typed. It asked its ownership question about the link's
TARGET and answered correctly about the wrong path.

So every path-valued argument is parsed by a `PathArg` and no subcommand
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
either path-valued and parsed by a `PathArg`, or becomes a filesystem
name somewhere else and takes the string half here while the one function that
owns its meaning settles the rest (`Spelled`) (a Destination spec is stored verbatim and
expanded per machine, so expanding it here would stop the Archive being
machine-neutral), or has a door of its own. tests/test_cli_arguments.py holds
that table and reads it off the parser, so an argument added to a subcommand
fails a test until somebody has said which door settles it.
"""

import errno
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, NoReturn

from carryon import fs
from carryon.text import printable

# What a subcommand needs the path FOR. The question is not "is this a valid path" - every one
# of these is a legal name - but "can this be used for what the command is about to do", which
# has a different answer per argument and is the reason one flag's refusal cannot be another's.
Want = Literal["dir to make", "file to make", "new file", "file to read"]
Shape = Literal["absent", "dir", "file", "other", "unanswered"]


def _refuse(flag: str, value: object, why: str) -> NoReturn:
    """A refusal naming the argument and the spelling the user gave it.

    `repr` of the value, the way `commands.common.parse_maps` names a bad `--map`: the
    difference between an empty argument and a missing one, or between a path and a path with a
    trailing space, is invisible otherwise. Through `printable` because a name may hold a newline
    or the ESC that starts a CSI sequence, and the sentence is the whole output.
    """
    raise SystemExit(f"{flag} {printable(repr(str(value)))}: {why}")


def spelling(value: str, flag: str) -> str:
    """The argument as text carryon can put in a name, or SystemExit.

    The half of the door that touches no filesystem, and the WHOLE of it for an argument that
    becomes a name somewhere else - a Destination spec, a machine name, a `--map` rule. Those
    must not be expanded here (a spec is stored verbatim and expanded against each machine's own
    home, which is what keeps an Archive machine-neutral), but a NUL in one surfaces as a
    ValueError from a syscall several commands later, with nothing to connect it to the argument.
    """
    if not value.strip():
        _refuse(flag, value, "empty value; omit the flag or pass a value")
    if "\x00" in value:
        _refuse(flag, value, "contains a NUL byte, which paths cannot contain")
    return value


def expanded(text: str, flag: str, home: Path) -> Path:
    """'~' against the home this command is running under.

    Never `os.path.expanduser`, which reads `$HOME` from the environment: the rest of this
    package expands against the home it was handed, and a test could not point the two anywhere.
    A leading '~' that is not this machine's home is refused rather than left alone:
    `Path('~alice/x')` is a RELATIVE path, under the working directory, which is nobody's home.
    """
    if text == "~":
        return home
    if text.startswith("~/"):
        # lstrip, because `Path('/home/me') / '/etc'` is `/etc`: a '~//etc' would otherwise
        # expand to somewhere outside the home it names.
        return home / text[2:].lstrip("/")
    if text.startswith("~"):
        _refuse(flag, text, "only '~' for your own home is expanded; pass the full path instead")
    return Path(text)


def _absolute(path: Path, flag: str) -> Path:
    """The same path, against the working directory if it is relative. Absolute, not resolved:
    `resolve()` also made a path absolute, and every ownership question downstream took its
    answer about the link's target."""
    if path.is_absolute():
        return path
    try:
        return Path.cwd() / path
    except OSError as exc:
        _refuse(flag, path, "relative path and cannot determine current working directory "
                            f"({exc.strerror or exc})")


def shape(path: Path, *, follow: bool) -> tuple[Shape, str]:
    """(kind, why) for one name - never an exception.

    `stat` rather than `Path.exists()`: exists() swallows exactly four errnos and raises
    every other one, EACCES included. `follow` is the difference between a parent and a leaf: a
    parent reached through a link is ordinary - `/tmp` is one on macOS - and a leaf is asked
    about as itself, because what stands AT the name is the question.
    """
    try:
        info = path.stat(follow_symlinks=follow)
    except (OSError, ValueError) as exc:  # ValueError: a NUL
        if isinstance(exc, OSError) and exc.errno in {errno.ENOENT, errno.ENOTDIR}:
            return "absent", ""
        why = exc.strerror if isinstance(exc, OSError) else None
        return "unanswered", f"cannot inspect path ({why or exc})"
    kind: Shape = ("dir" if stat.S_ISDIR(info.st_mode) else
                   "file" if stat.S_ISREG(info.st_mode) else "other")
    return kind, ""


def named_path(value: str, flag: str, want: Want, home: Path) -> Path:
    """The path the user named, made absolute but never resolved, once it can be used for
    `want`; otherwise a sentence naming the flag."""
    path = _absolute(expanded(spelling(value, flag), flag, home), flag)
    if want == "file to read":
        kind, why = shape(path, follow=True)
        if kind != "file":
            _refuse(flag, path, "no such file" if kind == "absent" else why or
                    "not a regular file")
        return path
    if path.name in {"", ".."}:
        _refuse(flag, path, "must name a file or directory, not '/' or '..'")
    _parent(path, flag, home)
    why = _leaf_refusal(shape(path, follow=False)[0], want)
    if why is not None:
        _refuse(flag, path, why)
    return path


def _parent(path: Path, flag: str, home: Path) -> None:
    """The directory a written path lands in: there, a directory, and nobody else's."""
    kind, why = shape(path.parent, follow=True)
    if kind == "absent":
        _refuse(flag, path, f"parent directory {printable(str(path.parent))} does not exist; "
                            "create it first or check the path")
    if kind != "dir":
        _refuse(flag, path, why or f"{printable(str(path.parent))} is not a directory")
    owner = fs.held_by(path, home)
    if owner is not None:
        _refuse(flag, path, fs.refusal(owner))


def _leaf_refusal(kind: Shape, want: Want) -> str | None:
    if want == "dir to make" and kind not in {"absent", "dir"}:
        return "exists and is not a directory"
    if want == "file to make" and kind == "dir":
        return "is a directory; expected a file path"
    if want == "new file" and kind != "absent":
        return "already exists; remove it or pass another path with --out"
    return None


@dataclass(frozen=True)
class PathArg:
    """An argparse `type=` for a path-valued argument, against the home the command runs under."""

    flag: str
    want: Want

    def __call__(self, value: str) -> Path:
        return named_path(value, self.flag, self.want, Path.home())


@dataclass(frozen=True)
class Spelled:
    """An argparse `type=` for text that becomes a name elsewhere: the string half only.

    `optional`: an empty value reads as the flag left out, as `init --dest ''` always has."""

    flag: str
    optional: bool = False

    def __call__(self, value: str) -> str:
        return value if self.optional and not value else spelling(value, self.flag)
