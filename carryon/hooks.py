"""Hooks - an agent's own session events running carryon (ADR-0019).

A session end pushes the History and nothing else, and it cannot wait for
the push: Claude Code cancels a SessionEnd hook after 1.5 seconds. So
`carryon hook session-end` starts the push as a detached process and returns
at once, and that process has a timeout of its own.

The detached job never speaks, because nobody is listening. It writes what
happened into ~/.carryon instead: a line in hook.log when something went
wrong, and a record of the last run that `status` and the next session start
read.
"""

from __future__ import annotations

import argparse
import contextlib
import io
import json
import pathlib
import re
import signal
import subprocess
import sys

from . import fs, config, lock
from .text import printable

# How long the detached push may run before it gives up (ADR-0019).
JOB_TIMEOUT = 120

# The directory this package sits in, so the detached job imports the same
# carryon that started it and not a `carryon/` folder in the agent's project.
_PACKAGE_ROOT = str(pathlib.Path(__file__).resolve().parents[1])


def _job_argv() -> list:
    """The detached job's command line. `-I` keeps the agent's project
    folder and PYTHON* variables off the import path."""
    return [sys.executable, "-I", "-c",
            f"import sys; sys.path.insert(0, {_PACKAGE_ROOT!r}); "
            "from carryon.hooks import job; sys.exit(job())"]


def session_end(home) -> int:
    """Start the History push in a process of its own and return. Always 0:
    a hook never fails the agent."""
    home = pathlib.Path(home)
    try:
        subprocess.Popen(_job_argv(), cwd=home, stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         start_new_session=True, close_fds=True)
    except OSError as exc:
        log(home, f"session end: could not start the push: {exc}")
    return 0


class _TimedOut(Exception):
    pass


def _give_up(_signum, _frame):
    raise _TimedOut()


def job(home=None) -> int:
    """The detached session-end job: push the History, then record what a
    session start should say. Whatever happens it exits 0, and it says so
    only in ~/.carryon."""
    home = pathlib.Path(home) if home is not None else pathlib.Path.home()
    if not _configured(home):
        return 0
    signal.signal(signal.SIGALRM, _give_up)
    signal.alarm(JOB_TIMEOUT)
    why = pushed = None
    try:
        # Without waiting: whoever holds it is writing to the Archive now,
        # and the next session end pushes whatever this one would have.
        with lock.archive_lock(home, typed=False):
            why = _quietly(_push_history, home)
            pushed = not why
            # Asked only after a push that went through: one that did not
            # has nothing new to say about the Archive.
            waiting = None if why else _quietly(_waiting, home)
            _record(home, why, waiting if isinstance(waiting, dict) else None)
    except lock.HeldError as held:
        log(home, f"session end: skipped - another carryon command holds "
                  f"{held}; the next session end pushes")
        return 0
    except BaseException as exc:  # the lock would not open, or time ran out
        # Time running out after the push went through is not a failed
        # push: only the look at what is waiting was cut short.
        why = None if pushed else _Failed(_why(exc))
        _record(home, why, None)
    finally:
        signal.alarm(0)
    if isinstance(why, _Failed):
        log(home, f"session end: push failed - {why}")
    return 0


def _configured(home) -> bool:
    """Whether this machine has a Destination. The hook travels with the
    Setup, so it also runs where carryon is installed and was never set up,
    and there it does nothing and leaves nothing behind. A config that will
    not read is a failure worth recording, so it counts as configured."""
    try:
        return bool(config.load(home).destination)
    except SystemExit:
        return True


class _Failed(str):
    """Why a step of the job did not finish."""


def _why(exc) -> str:
    if isinstance(exc, _TimedOut):
        return f"gave up after {JOB_TIMEOUT}s"
    if isinstance(exc, SystemExit):
        return str(exc.code)
    return f"{type(exc).__name__}: {exc}"


def _quietly(step, home):
    """Run one step of the job with its printing kept, and turn a refusal or
    a crash into a _Failed. A timeout is not caught here: it ends the job."""
    said = io.StringIO()
    try:
        with contextlib.redirect_stdout(said), contextlib.redirect_stderr(said):
            return step(home, said)
    except _TimedOut:
        raise
    except SystemExit as exc:
        if exc.code in (None, 0):
            return None
        return _Failed(_why(exc))
    except Exception as exc:  # a hook must never raise into nobody
        return _Failed(_why(exc))


def _push_history(home, said):
    from .commands import push

    code = push.run(argparse.Namespace(apply=True, category="history",
                                        agent=None, verbose=False), home)
    if code != 0:
        return _Failed(_last_line(said.getvalue())
                       or f"push exited {code}")
    return None


def _waiting(home, _said) -> dict:
    from . import status

    found = status.survey(home)
    return {"to_pull": found.to_pull, "setup_from": found.setup_from}


def _last_line(text: str) -> str:
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    return lines[-1] if lines else ""


# --- what the job leaves behind ----------------------------------------------

LOG_NAME = "hook.log"
LOG_KEEP = 200   # lines; the log is for the last few failures, not history


def log(home, line: str) -> None:
    """Append one line to ~/.carryon/hook.log, keeping the last LOG_KEEP.
    Never raises: a log that cannot be written is one more thing nobody is
    there to hear."""
    from .commands.common import utc_now as _utc_now

    try:
        path = fs.state_write_path(home, LOG_NAME)
        if isinstance(path, fs.Refused):
            return
        before = fs.read_state_bytes(path)
        before = before if isinstance(before, bytes) else b""
        lines = before.decode("utf-8", "replace").splitlines()
        lines.append(f"{_utc_now()} {' '.join(line.split())}")
        fs.write_state_bytes(
            path, ("\n".join(lines[-LOG_KEEP:]) + "\n").encode("utf-8"))
    except Exception:
        pass


RECORD_NAME = "hook.json"


def _record(home, failed, waiting) -> None:
    """What the last session end found, for `status` and the next session
    start. What was waiting is kept from the run before when this one could
    not look, so one failed push does not hide a newer Setup."""
    from .commands.common import utc_now as _utc_now

    try:
        path = fs.state_write_path(home, RECORD_NAME)
        if isinstance(path, fs.Refused):
            return
        before = fs.read_state_json(path)
        before = before if isinstance(before, dict) else {}
        record = {"at": _utc_now(),
                  "failed": str(failed) if failed is not None else None,
                  "to_pull": before.get("to_pull", 0),
                  "setup_from": before.get("setup_from")}
        if waiting is not None:
            record.update(waiting)
        fs.write_state_bytes(
            path, (json.dumps(record, indent=2) + "\n").encode("utf-8"))
    except Exception:
        pass


def _read_record(home) -> dict:
    try:
        value = fs.read_state_json(fs.state_dir(pathlib.Path(home)) / RECORD_NAME)
    except Exception:
        return {}
    return value if isinstance(value, dict) else {}


def last_failure(home) -> str:
    """The sentence `status` prints when the last automatic push failed, or
    '' when it did not (or none has run)."""
    record = _read_record(home)
    failed = record.get("failed")
    if not isinstance(failed, str) or not failed:
        return ""
    return (f"Hook: the History push when a session ended "
            f"({_when(record.get('at'))}) failed - "
            f"{printable(failed).rstrip('. ')}. "
            "Details in ~/.carryon/hook.log; `carryon sync --apply` "
            "carries the History now.")


def _when(at) -> str:
    at = at if isinstance(at, str) else ""
    return at[:16].replace("T", " ") if len(at) >= 16 else "time unknown"


# --- a session starts --------------------------------------------------------


def session_start_line(home) -> str:
    """The one line a session start shows the person, or '' for nothing.
    Read from what the last session end recorded: no network."""
    record = _read_record(home)
    failed = record.get("failed")
    if isinstance(failed, str) and failed:
        return ("carryon: the History push when your last session ended "
                "failed - run `carryon status`")
    parts = []
    to_pull = record.get("to_pull")
    if isinstance(to_pull, int) and not isinstance(to_pull, bool) \
            and to_pull > 0:
        parts.append(f"{to_pull} History item{'' if to_pull == 1 else 's'} "
                     "to pull (`carryon sync --apply`)")
    source = record.get("setup_from")
    if isinstance(source, str) and source:
        parts.append(f"a newer Setup from {printable(source)} "
                     "(`carryon pull --apply`)")
    if not parts:
        return ""
    return "carryon: " + " and ".join(parts) + " waiting"


def session_start(home) -> int:
    """Print the line as Claude Code's `systemMessage`, which the person
    sees and the model does not (ADR-0019). Plain stdout from a
    SessionStart hook would go into the model's context. Always 0."""
    try:
        line = session_start_line(home)
    except Exception:
        return 0
    if line:
        print(json.dumps({"systemMessage": line}))
    return 0


# --- installing them ---------------------------------------------------------
#
# Into ~/.claude/settings.json, which the Setup carries: opting in on one
# machine opts in wherever that Setup is pulled. No absolute path, because
# the command travels, and quiet on a machine without carryon.

SETTINGS = (".claude", "settings.json")

# (event, matcher, command). SessionEnd for every reason, since /clear and
# /resume end a Session too. SessionStart only when a person opens one.
HOOKS = (
    ("SessionEnd", None,
     "command -v carryon >/dev/null 2>&1 && carryon hook session-end || true"),
    ("SessionStart", "startup|resume",
     "command -v carryon >/dev/null 2>&1 && carryon hook session-start "
     "|| true"),
)

# How carryon knows its own entries, whatever an older version wrote.
_OURS = re.compile(r"\bcarryon hook session-(?:end|start)\b")


def _ours(entry) -> bool:
    return (isinstance(entry, dict) and isinstance(entry.get("command"), str)
            and _OURS.search(entry["command"]) is not None)


def _load_settings(home):
    """(path, settings) or SystemExit. An absent file is an empty one."""
    from .adapters import is_installed

    if not is_installed("claude-code", home):
        raise SystemExit("Claude Code is not set up on this machine (no "
                         "~/.claude). Run `claude` once, then install the "
                         "hooks.")
    path = home.joinpath(*SETTINGS)
    if not path.exists() and not path.is_symlink():
        return path, {}
    data, why = config.read_carryable(path, home, leaves_machine=False)
    if data is None:
        raise SystemExit(f"~/.claude/settings.json: {why}")
    try:
        settings = json.loads(data.decode("utf-8")) if data.strip() else {}
    except (UnicodeDecodeError, ValueError) as exc:
        raise SystemExit(f"~/.claude/settings.json is not JSON carryon can "
                         f"read ({exc}); fix it, then install the hooks.")
    if not isinstance(settings, dict) or not isinstance(
            settings.get("hooks", {}), dict):
        raise SystemExit("~/.claude/settings.json is not shaped the way "
                         "Claude Code writes it (an object, with `hooks` an "
                         "object); carryon will not edit it.")
    return path, settings


def _groups(hooks, event) -> list:
    groups = hooks.get(event, [])
    if not isinstance(groups, list):
        raise SystemExit(f"~/.claude/settings.json: hooks.{event} is not a "
                         "list; carryon will not edit it.")
    return groups


def _installed(hooks, event) -> bool:
    return any(_ours(entry)
               for group in _groups(hooks, event) if isinstance(group, dict)
               for entry in (group.get("hooks") or [])
               if isinstance(group.get("hooks"), list))


def install(args, home) -> int:
    home = pathlib.Path(home)
    path, settings = _load_settings(home)
    hooks = settings.setdefault("hooks", {})
    added = []
    for event, matcher, command in HOOKS:
        if _installed(hooks, event):
            continue
        group = {"matcher": matcher} if matcher else {}
        group["hooks"] = [{"type": "command", "command": command}]
        _groups(hooks, event)
        hooks.setdefault(event, []).append(group)
        added.append(event)
    if not added:
        print("carryon's hooks are already in ~/.claude/settings.json.")
        return 0
    return _finish(args, home, path, settings, [
        "When a session ends: push the History in the background "
        "(SessionEnd).",
        "When a session starts: say in one line if something is waiting "
        "to pull, read from what the last session end found "
        "(SessionStart).",
    ], "Push the Setup so the hooks reach your other machines: "
       "`carryon push --apply`.")


def uninstall(args, home) -> int:
    home = pathlib.Path(home)
    path, settings = _load_settings(home)
    hooks = settings.get("hooks", {})
    removed = False
    for event in list(hooks):
        groups = _groups(hooks, event)
        kept = []
        for group in groups:
            entries = group.get("hooks") if isinstance(group, dict) else None
            if not isinstance(entries, list):
                kept.append(group)
                continue
            left = [entry for entry in entries if not _ours(entry)]
            if len(left) != len(entries):
                removed = True
                if not left:
                    continue
                group = dict(group, hooks=left)
            kept.append(group)
        if kept:
            hooks[event] = kept
        else:
            del hooks[event]
    if not removed:
        print("carryon's hooks are not in ~/.claude/settings.json.")
        return 0
    if not hooks:
        settings.pop("hooks", None)
    return _finish(args, home, path, settings, [
        "Remove carryon's SessionEnd and SessionStart hooks; every other "
        "hook stays."],
        "Push the Setup so your other machines stop running them too: "
        "`carryon push --apply`.")


def _finish(args, home, path, settings, lines, then) -> int:
    apply = bool(getattr(args, "apply", False))
    print(("Changed" if apply else "Would change") +
          " ~/.claude/settings.json:")
    for line in lines:
        print(f"  {line}")
    if not apply:
        print("\nDry run. Re-run with --apply to write it.")
        return 0
    data = (json.dumps(settings, indent=2) + "\n").encode("utf-8")
    why = fs.write_owned(path, data, home)
    if why is not None:
        raise SystemExit(f"~/.claude/settings.json: {why}")
    print(f"\n{then}")
    return 0
