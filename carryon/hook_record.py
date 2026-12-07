"""What the detached session-end job leaves behind, and what reads it (ADR-0019).

The job never speaks, because nobody is listening. It writes into ~/.carryon instead: a line in
hook.log when something went wrong, and hook.json, a record of the last run that `status` and
the next session start read. Neither read touches the network.
"""

import json
from dataclasses import dataclass
from pathlib import Path

from carryon import fs
from carryon.commands.common import utc_now
from carryon.model import is_object
from carryon.text import printable

LOG_NAME = "hook.log"
LOG_KEEP = 200  # lines; the log is for the last few failures, not history
RECORD_NAME = "hook.json"
_MINUTE = len("2026-01-01T00:00")  # a recorded time, cut to the minute


@dataclass(frozen=True)
class Waiting:
    """What the Archive held for this machine once the push went through."""

    to_pull: int
    setup_from: str | None  # the machine whose newer Setup a pull would bring


def log(home: Path, line: str) -> None:
    """Append one line to ~/.carryon/hook.log, keeping the last LOG_KEEP. A log that cannot be
    written is one more thing nobody is there to hear, so it is let go."""
    path = fs.state_write_path(home, LOG_NAME)
    if isinstance(path, fs.Refused):
        return
    before = fs.read_state_bytes(path)
    lines = (before if isinstance(before, bytes) else b"").decode("utf-8", "replace").splitlines()
    # printable: a line may carry a lone surrogate (a non-UTF-8 path, an exception's text), which
    # no strict encoder takes, and the log is the one place nobody is watching for the error.
    lines.append(f"{utc_now()} {printable(' '.join(line.split()))}")
    _ = fs.write_state_bytes(path, ("\n".join(lines[-LOG_KEEP:]) + "\n").encode(
        "utf-8", "backslashreplace"))


def save(home: Path, failed: str | None, waiting: Waiting | None) -> None:
    """What this session end found. What was waiting is kept from the run before when this one
    could not look, so one failed push does not hide a newer Setup."""
    path = fs.state_write_path(home, RECORD_NAME)
    if isinstance(path, fs.Refused):
        return
    before = _read(home)
    record = {"at": utc_now(), "failed": failed,
              "to_pull": before.get("to_pull", 0), "setup_from": before.get("setup_from")}
    if waiting is not None:
        record |= {"to_pull": waiting.to_pull, "setup_from": waiting.setup_from}
    _ = fs.write_state_bytes(path, (json.dumps(record, indent=2) + "\n").encode("utf-8"))


def _read(home: Path) -> dict[str, object]:
    value = fs.read_state_json(fs.state_dir(home) / RECORD_NAME)
    return value if is_object(value) else {}


def last_failure(home: Path) -> str:
    """The sentence `status` prints when the last automatic push failed, or ''."""
    record = _read(home)
    failed, at = record.get("failed"), record.get("at")
    if not isinstance(failed, str) or not failed:
        return ""
    when = (printable(at[:_MINUTE].replace("T", " ")) if isinstance(at, str) and len(at) >= _MINUTE
            else "time unknown")
    return (f"Hook: the History push when a session ended ({when}) failed - "
            f"{printable(failed).rstrip('. ')}. Details in ~/.carryon/hook.log; "
            "`carryon sync --apply` carries the History now.")


def session_start_line(home: Path) -> str:
    """The one line a session start shows the person, or '' for nothing."""
    record = _read(home)
    failed = record.get("failed")
    if isinstance(failed, str) and failed:
        return ("carryon: the History push when your last session ended failed - run "
                "`carryon status`")
    to_pull, source = record.get("to_pull"), record.get("setup_from")
    parts = [*([(f"{to_pull} History item{'' if to_pull == 1 else 's'} to pull "
                 "(`carryon sync --apply`)")]
               if isinstance(to_pull, int) and not isinstance(to_pull, bool) and to_pull > 0
               else []),
             *([f"a newer Setup from {printable(source)} (`carryon pull --apply`)"]
               if isinstance(source, str) and source else [])]
    return f"carryon: {' and '.join(parts)} waiting" if parts else ""
