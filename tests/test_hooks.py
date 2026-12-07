"""Hooks, driven the way Claude Code drives them: the real CLI in its own
process (ADR-0019).

What can only be seen from outside the process is what is tested here. A
session end has to hand the agent back its turn at once and still get the
History into the Archive, which is two processes, so it is one subprocess
test. And the lock is between processes by definition.

Every home is synthetic (test_sync's machine-a) and the Destination is a
directory. The child is given HOME and nothing else of the test's, and it
runs from a folder that is not this repository, the way an agent's session
does. All transcript content is invented.
"""

import contextlib
import json
import os
import pathlib
import subprocess
import sys
import time

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from carryon import archive, keyring, lock  # noqa: E402
from carryon.commands import init as init_cmd, push as push_cmd  # noqa: E402
from carryon.destinations.directory import DirectoryDestination  # noqa: E402
from tests.test_sync import (UUID_A, UUID_C, UUID_E, UUID_F,  # noqa: E402
                             build_home_a, ns)

# What Claude Code allows a SessionEnd hook before it cancels it (ADR-0019).
SESSION_END_BUDGET = 1.5
# How long the detached push may take to land in a test. Generous, because a
# loaded CI runner is slow, and only spent when something is wrong.
LANDING_LIMIT = 60

# carryon as a hook runs it: from the agent's project folder, with whatever
# is on the person's PATH. Imported from this checkout rather than from a
# folder the child's cwd happens to hold.
CARRYON = [sys.executable, "-I", "-c",
           f"import sys; sys.path.insert(0, {str(ROOT)!r}); "
           "from carryon.cli import main; sys.exit(main(sys.argv[1:]))"]


@pytest.fixture(autouse=True)
def file_keyring(monkeypatch):
    """Never let a test near the real OS keychain. The child process reads
    the key file `init` leaves when the fallback is forced."""
    monkeypatch.setattr(keyring, "_backend", lambda platform=None: "file")


@pytest.fixture
def machine(tmp_path):
    """machine-a, initialised against a directory Destination, nothing
    pushed yet."""
    home = build_home_a(tmp_path)
    spec = str(tmp_path / "archive")
    assert init_cmd.run(ns(dest=spec, machine="machine-a"), home) == 0
    project = tmp_path / "some-project"
    project.mkdir()
    return home, spec, project


def carryon(home, cwd, *argv, stdin=""):
    env = {key: value for key, value in os.environ.items()
           if not key.startswith("PYTHON")}
    env["HOME"] = str(home)
    return subprocess.run(CARRYON + list(argv), input=stdin, cwd=cwd,
                          env=env, capture_output=True, text=True,
                          timeout=LANDING_LIMIT)


def archived_sessions(home, spec) -> set:
    """What the Archive's Index lists, or nothing while a push is still
    writing: Session objects land before the Index that names them, and
    load_index refuses that state rather than call it empty."""
    dest = DirectoryDestination(pathlib.Path(spec))
    try:
        index = archive.load_index(dest, keyring.fetch_master(home=home))
    except SystemExit:
        return set()
    return set(index.sessions)


def wait_for(condition):
    deadline = time.monotonic() + LANDING_LIMIT
    while time.monotonic() < deadline:
        if condition():
            return True
        time.sleep(0.1)
    return False


SESSION_END = json.dumps({"hook_event_name": "SessionEnd", "reason": "other",
                          "session_id": UUID_A})


def test_a_session_end_returns_at_once_and_the_history_still_lands(machine):
    home, spec, project = machine
    started = time.monotonic()
    done = carryon(home, project, "hook", "session-end", stdin=SESSION_END)
    took = time.monotonic() - started

    assert (done.returncode, done.stdout, done.stderr) == (0, "", "")
    assert took < SESSION_END_BUDGET
    everything = {UUID_A, UUID_C, UUID_E, UUID_F}
    assert wait_for(lambda: archived_sessions(home, spec) == everything)
    # Only the History: this machine's Setup stays a deliberate push.
    assert not (pathlib.Path(spec) / archive.setup_key("machine-a")).exists()


# --- the lock ----------------------------------------------------------------


@contextlib.contextmanager
def held_elsewhere(home):
    """The Archive lock, held by another process for as long as the block
    runs - the way a typed `sync` holds it while a session end fires."""
    holder = subprocess.Popen(
        [sys.executable, "-I", "-c",
         f"import sys, time; sys.path.insert(0, {str(ROOT)!r}); "
         "from carryon import lock; "
         "held = lock.archive_lock(sys.argv[1], typed=False); "
         "held.__enter__(); print('held', flush=True); time.sleep(600)",
         str(home)],
        stdout=subprocess.PIPE, text=True)
    try:
        assert holder.stdout.readline() == "held\n"
        yield
    finally:
        holder.kill()
        holder.wait()
        holder.stdout.close()


def test_a_typed_push_waits_for_the_lock_then_names_it(machine):
    home, spec, _project = machine
    with held_elsewhere(home):
        started = time.monotonic()
        with pytest.raises(SystemExit) as refused:
            push_cmd.run(ns(apply=True), home)
        took = time.monotonic() - started

    assert took >= lock.TYPED_WAIT
    assert str(home / ".carryon" / "archive.lock") in str(refused.value.code)
    assert archived_sessions(home, spec) == set()


def hook_log(home) -> str:
    path = home / ".carryon" / "hook.log"
    return path.read_text() if path.exists() else ""


def test_a_session_end_that_finds_the_lock_held_leaves_it_to_the_next(
        machine):
    home, spec, project = machine
    with held_elsewhere(home):
        started = time.monotonic()
        done = carryon(home, project, "hook", "session-end",
                       stdin=SESSION_END)
        assert (done.returncode, done.stdout, done.stderr) == (0, "", "")
        assert wait_for(lambda: "archive.lock" in hook_log(home))
        # It did not wait the way a typed command does.
        assert time.monotonic() - started < lock.TYPED_WAIT
        assert archived_sessions(home, spec) == set()

    carryon(home, project, "hook", "session-end", stdin=SESSION_END)
    assert wait_for(lambda: archived_sessions(home, spec)
                    == {UUID_A, UUID_C, UUID_E, UUID_F})
