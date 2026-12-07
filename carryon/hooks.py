"""Hooks - an agent's own session events running carryon (ADR-0019).

A session end pushes the History and nothing else, and it cannot wait for the push: Claude Code
cancels a SessionEnd hook after 1.5 seconds. So `carryon hook session-end` starts the push as a
detached process and returns at once, and that process has a timeout of its own. What the job
found goes into ~/.carryon (hook_record), for `status` and the next session start.
"""

import argparse
import io
import json
import re
import signal
import subprocess
import sys
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import dataclass
from pathlib import Path
from types import FrameType, TracebackType
from typing import NoReturn, Self

from carryon import config, fs, hook_record, lock, status
from carryon.adapters import is_installed
from carryon.commands import common, push
from carryon.model import is_list, is_object

JOB_TIMEOUT = 120  # how long the detached push may run before it gives up (ADR-0019)

# The directory this package sits in, so the detached job imports the same carryon that started
# it and not a `carryon/` folder in the agent's project.
_PACKAGE_ROOT = str(Path(__file__).resolve().parents[1])


def _job_argv() -> list[str]:
    """The detached job's command line. `-I` keeps the agent's project folder and PYTHON*
    variables off the import path."""
    return [sys.executable, "-I", "-c", (f"import sys; sys.path.insert(0, {_PACKAGE_ROOT!r}); "
                                         "from carryon.hooks import job; sys.exit(job())")]


def session_end(home: Path) -> int:
    """Start the History push in a process of its own and return. Always 0: a hook never fails
    the agent."""
    try:
        _ = subprocess.Popen(_job_argv(), cwd=home, stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                             start_new_session=True, close_fds=True)
    except OSError as exc:
        hook_record.log(Path(home), f"session end: could not start the push: {exc}")
    return 0


def session_start(home: Path) -> int:
    """Print the line as Claude Code's `systemMessage`, which the person sees and the model does
    not (ADR-0019): plain stdout from a SessionStart hook would go into the model's context."""
    line = hook_record.session_start_line(Path(home))
    if line:
        print(json.dumps({"systemMessage": line}))
    return 0


# --- the detached job --------------------------------------------------------------------------


class _TimedOut(BaseException):
    """The job's own timeout. A BaseException, so a step's _Caught lets it through."""


def _give_up(_signum: int, _frame: FrameType | None) -> NoReturn:
    raise _TimedOut


@dataclass
class _Caught:
    """Turns what a block raises into why it failed, and lets nothing out.

    The detached job has nobody to raise to: a crash that escaped would leave no record, and
    `status` would never say the push failed. So whatever a step raises is caught here and
    recorded - which is why this is not an `except Exception`: it is what the job says. A step
    (everything=False) lets the timeout and Ctrl-C through to the job, which records those."""

    everything: bool
    why: str | None = None

    def __enter__(self) -> Self:
        return self

    def __exit__(self, kind: type[BaseException] | None, exc: BaseException | None,
                 tb: TracebackType | None) -> bool:
        if exc is None or not (self.everything or isinstance(exc, Exception | SystemExit)):
            return False
        if not (isinstance(exc, SystemExit) and (exc.code is None or exc.code == 0)):
            self.why = _why(exc)
        return True


def _why(exc: BaseException) -> str:
    if isinstance(exc, _TimedOut):
        return f"gave up after {JOB_TIMEOUT}s"
    if isinstance(exc, SystemExit):
        return str(exc.code)
    return f"{type(exc).__name__}: {exc}"


def job(home: Path | None = None) -> int:
    """The detached session-end job: push the History, then record what a session start should
    say. Whatever happens it exits 0, and it says so only in ~/.carryon."""
    home = Path.home() if home is None else Path(home)
    if not _configured(home):
        return 0
    _ = signal.signal(signal.SIGALRM, _give_up)
    _ = signal.alarm(JOB_TIMEOUT)
    try:
        failed = _locked(home)
    finally:
        _ = signal.alarm(0)
    if failed is not None:
        hook_record.log(home, f"session end: push failed - {failed}")
    return 0


def _configured(home: Path) -> bool:
    """Whether this machine has a Destination. The hook travels with the Setup, so it also runs
    where carryon was never set up, and there it does nothing and leaves nothing behind. A
    config that will not read is a failure worth recording, so it counts as configured."""
    try:
        return bool(config.load(home).destination)
    except SystemExit:
        return True


def _locked(home: Path) -> str | None:
    """Why the push failed, or None. Without waiting for the lock: whoever holds it is writing
    to the Archive now, and the next session end pushes whatever this one would have."""
    pushed: list[bool] = []
    with _Caught(everything=True) as caught:  # the lock would not open, or time ran out
        try:
            with lock.archive_lock(home, typed=False):
                return _push_and_look(home, pushed)
        except lock.HeldError as held:
            hook_record.log(home, f"session end: skipped - another carryon command holds "
                                  f"{held}; the next session end pushes")
            return None
    # Time running out after the push went through is not a failed push: only the look at what
    # is waiting was cut short.
    failed = None if pushed else caught.why
    hook_record.save(home, failed, None)
    return failed


def _push_and_look(home: Path, pushed: list[bool]) -> str | None:
    why = _pushed(home)
    if why is None:
        pushed.append(True)
    # Asked only after a push that went through: one that did not has nothing new to say.
    hook_record.save(home, why, None if why is not None else _waiting(home))
    return why


def _pushed(home: Path) -> str | None:
    """Why the History push failed, or None. What it printed is kept for the reason."""
    said, code = io.StringIO(), 0
    with _Caught(everything=False) as caught, redirect_stdout(said), redirect_stderr(said):
        code = push.run(argparse.Namespace(apply=True, category="history", agent=None,
                                           verbose=False), home)
    if caught.why is not None or code == 0:
        return caught.why
    lines = [line.strip() for line in said.getvalue().splitlines() if line.strip()]
    return lines[-1] if lines else f"push exited {code}"


def _waiting(home: Path) -> hook_record.Waiting | None:
    said = io.StringIO()
    with _Caught(everything=False), redirect_stdout(said), redirect_stderr(said):
        found = status.survey(home)
        return hook_record.Waiting(found.to_pull, found.setup_from)
    return None


# --- installing them ---------------------------------------------------------------------------
#
# Into ~/.claude/settings.json, which the Setup carries: opting in on one machine opts in
# wherever that Setup is pulled. No absolute path, because the command travels, and quiet on a
# machine without carryon.

SETTINGS = (".claude", "settings.json")

# (event, matcher, command). SessionEnd for every reason, since /clear and /resume end a Session
# too. SessionStart only when a person opens one.
HOOKS: tuple[tuple[str, str | None, str], ...] = (
    ("SessionEnd", None,
     "command -v carryon >/dev/null 2>&1 && carryon hook session-end || true"),
    ("SessionStart", "startup|resume",
     "command -v carryon >/dev/null 2>&1 && carryon hook session-start || true"),
)

# How carryon knows its own entries, whatever an older version wrote.
_OURS = re.compile(r"\bcarryon hook session-(?:end|start)\b")


@dataclass(frozen=True)
class _Change:
    lines: tuple[str, ...]
    then: str


_INSTALL = _Change(
    ("When a session ends: push the History in the background (SessionEnd).",
     ("When a session starts: say in one line if something is waiting to pull, read from what "
      "the last session end found (SessionStart).")),
    "Push the Setup so the hooks reach your other machines: `carryon push --apply`.")
_UNINSTALL = _Change(
    ("Remove carryon's SessionEnd and SessionStart hooks; every other hook stays.",),
    "Push the Setup so your other machines stop running them too: `carryon push --apply`.")


def _ours(entry: object) -> bool:
    command = entry.get("command") if is_object(entry) else None
    return isinstance(command, str) and _OURS.search(command) is not None


def _load_settings(home: Path) -> tuple[Path, dict[str, object]]:
    """(path, settings) or SystemExit. An absent file is an empty one."""
    if not is_installed("claude-code", home):
        raise SystemExit("Claude Code is not set up on this machine (no ~/.claude). Run `claude` "
                         "once, then install the hooks.")
    path = home.joinpath(*SETTINGS)
    if not path.exists() and not path.is_symlink():
        return path, {}
    data, why = config.read_carryable(path, home, leaves_machine=False)
    if data is None:
        raise SystemExit(f"~/.claude/settings.json: {why}")
    try:
        settings: object = json.loads(data.decode("utf-8")) if data.strip() else {}
    except (UnicodeDecodeError, ValueError) as exc:
        raise SystemExit(f"~/.claude/settings.json is not JSON carryon can read ({exc}); fix "
                         "it, then install the hooks.") from None
    if not is_object(settings) or not is_object(settings.get("hooks", {})):
        raise SystemExit("~/.claude/settings.json is not shaped the way Claude Code writes it "
                         "(an object, with `hooks` an object); carryon will not edit it.")
    return path, settings


def _table(settings: dict[str, object]) -> dict[str, object]:
    """settings['hooks'], made when there is none (_load_settings refused any other shape)."""
    table = settings.get("hooks")
    if is_object(table):
        return table
    made: dict[str, object] = {}
    settings["hooks"] = made
    return made


def _groups(table: dict[str, object], event: str) -> list[object]:
    groups = table.get(event, [])
    if not is_list(groups):
        raise SystemExit(f"~/.claude/settings.json: hooks.{event} is not a list; carryon will "
                         "not edit it.")
    return groups


def _entries(group: object) -> list[object] | None:
    entries = group.get("hooks") if is_object(group) else None
    return entries if is_list(entries) else None


def install(args: argparse.Namespace, home: Path) -> int:
    home = Path(home)
    path, settings = _load_settings(home)
    table = _table(settings)
    added = False
    for event, matcher, command in HOOKS:
        groups = _groups(table, event)
        if any(_ours(entry) for group in groups for entry in _entries(group) or []):
            continue
        group: dict[str, object] = {"matcher": matcher} if matcher else {}
        group["hooks"] = [{"type": "command", "command": command}]
        table[event], added = [*groups, group], True
    if not added:
        print("carryon's hooks are already in ~/.claude/settings.json.")
        return 0
    return _finish(path, settings, home, _INSTALL, apply=common.flag(args, "apply"))


def uninstall(args: argparse.Namespace, home: Path) -> int:
    home = Path(home)
    path, settings = _load_settings(home)
    table = _table(settings)
    removed = False
    for event in list(table):
        kept, dropped = _without_ours(_groups(table, event))
        removed = removed or dropped
        if kept:
            table[event] = kept
        else:
            del table[event]
    if not removed:
        print("carryon's hooks are not in ~/.claude/settings.json.")
        return 0
    if not table:
        del settings["hooks"]
    return _finish(path, settings, home, _UNINSTALL, apply=common.flag(args, "apply"))


def _without_ours(groups: list[object]) -> tuple[list[object], bool]:
    """The groups with carryon's entries taken out, and whether there were any. A group left
    with no entries goes; one that never had any stays as it was."""
    kept: list[object] = []
    for group in groups:
        entries = _entries(group)
        left = [entry for entry in entries or [] if not _ours(entry)]
        if entries is None or len(left) == len(entries):
            kept.append(group)
        elif left and is_object(group):
            kept.append({**group, "hooks": left})
    return kept, any(_ours(entry) for group in groups for entry in _entries(group) or [])


def _finish(path: Path, settings: dict[str, object], home: Path, change: _Change, *,
            apply: bool) -> int:
    print(("Changed" if apply else "Would change") + " ~/.claude/settings.json:")
    for line in change.lines:
        print(f"  {line}")
    if not apply:
        print("\nDry run. Re-run with --apply to write it.")
        return 0
    why = fs.write_owned(path, (json.dumps(settings, indent=2) + "\n").encode("utf-8"), home)
    if why is not None:
        raise SystemExit(f"~/.claude/settings.json: {why}")
    print(f"\n{change.then}")
    return 0
