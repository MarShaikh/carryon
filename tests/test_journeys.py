"""carryon as a person runs it: the installed command, a home of its own.

Every test here runs the `carryon` console script as a subprocess, with $HOME
pointed at a temporary directory, and checks only what that person could
check: the exit code, the files on disk, and the two things they would copy
off the screen (a pairing code and a recovery key). Nothing here imports
carryon. The simplify rewrite (docs/simplify-plan.md) keeps the command line,
the Archive and the config and changes everything behind them, so these tests
should pass unchanged before and after it. They are the net under the rewrite.

Printed wording is not asserted: the rewrite may change it. Where a command
should refuse, the test checks the exit code and that nothing was written.

Secrets typed at a prompt (the recovery key, a passphrase) go through a real
pseudo-terminal, because carryon only asks when both ends are a terminal.

Every `init` passes --key-file, so no test can reach this machine's keychain.
"""

import dataclasses
import json
import os
import pathlib
import re
import select
import shutil
import subprocess
import sys
import time

import pytest

CARRYON = pathlib.Path(sys.executable).parent / "carryon"
TIMEOUT = 60

U1 = "11111111-1111-4111-8111-111111111111"
U2 = "22222222-2222-4222-8222-222222222222"
UB = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
CODEX_UUID = "019e071a-0017-7801-a6d4-76ade61e0a1d"

PAIR_CODE = re.compile(r"--join (\S+)")
RECOVERY_KEY = re.compile(r"[A-Z2-7]{4}(?:-[A-Z2-7]{4}){7}")

# What a home holds of each agent's Setup. "carried" lands on the second
# machine byte for byte; "kept" stays on the first machine only.
AGENT_FILES = {
    "claude-code": {
        "carried": {
            ".claude/settings.json": '{"model": "opus"}',
            ".claude/CLAUDE.md": "Answer briefly.\n",
            ".claude/skills/mine/SKILL.md": "a skill written here\n",
            ".claude/agents/reviewer.md": "review the diff\n",
            ".claude/commands/ship.md": "ship it\n",
        },
        "kept": {
            ".claude.json": '{"machineID": "a-only"}',
            ".claude/history.jsonl": '{"display": "prompt recall"}\n',
        },
    },
    "codex": {
        "carried": {
            ".codex/config.toml": 'model = "o3"\n',
            ".codex/AGENTS.md": "Be terse.\n",
            ".codex/memories/notes.md": "the build uses make\n",
        },
        "kept": {
            ".codex/auth.json": '{"token": "invented"}',
            ".codex/installation_id": "a-only\n",
        },
    },
    "cursor": {
        "carried": {
            ".cursor/rules/style.mdc": "tabs, not spaces\n",
            ".cursor/commands/review.md": "review it\n",
        },
        "kept": {
            ".cursor/ide_state.json": "{}",
        },
    },
    "agents-convention": {
        "carried": {
            ".agents/.skill-lock.json": '{"version": 3, "skills": {}}',
        },
        "kept": {},
    },
}


# --- a machine ---------------------------------------------------------------


@dataclasses.dataclass
class Machine:
    home: pathlib.Path
    env: dict

    def _argv(self, argv) -> list:
        if argv and argv[0] == "init":
            assert "--key-file" in argv, "an init without --key-file uses the real keychain"
        return [str(CARRYON), *argv]

    def run(self, *argv, code=0) -> str:
        """Run carryon with no terminal; return what it printed."""
        done = subprocess.run(self._argv(argv), env=self.env, cwd=self.home,
                              stdin=subprocess.DEVNULL, capture_output=True,
                              text=True, timeout=TIMEOUT, check=False)
        out = done.stdout + done.stderr
        assert done.returncode == code, f"carryon {' '.join(argv)} -> {done.returncode}\n{out}"
        return out

    def tty(self, *argv, answers, code=0) -> str:
        """Run carryon at a terminal, typing each answer at the next prompt."""
        primary, secondary = os.openpty()
        proc = subprocess.Popen(self._argv(argv), env=self.env, cwd=self.home,
                                stdin=secondary, stdout=secondary, stderr=secondary,
                                start_new_session=True)
        os.close(secondary)
        out, queue, answered_at = b"", list(answers), 0
        deadline = time.monotonic() + TIMEOUT
        try:
            while time.monotonic() < deadline:
                ready, _, _ = select.select([primary], [], [], 0.5)
                if ready:
                    try:
                        chunk = os.read(primary, 4096)
                    except OSError:  # Linux: the other end closed
                        break
                    if not chunk:
                        break
                    out += chunk
                    if out[answered_at:].rstrip().endswith(b":"):
                        # a prompt nobody planned an answer for gets end of input
                        os.write(primary, queue.pop(0).encode() + b"\n" if queue else b"\x04")
                        answered_at = len(out)
                elif proc.poll() is not None:
                    break
            returncode = proc.wait(timeout=TIMEOUT)
        finally:
            os.close(primary)
            if proc.poll() is None:
                proc.kill()
        text = out.decode(errors="replace")
        assert returncode == code, f"carryon {' '.join(argv)} -> {returncode}\n{text}"
        return text

    def init(self, dest, *more) -> str:
        return self.run("init", "--dest", dest, "--key-file", "--machine", self.home.name, *more)

    @property
    def key_file(self) -> pathlib.Path:
        return self.home / ".carryon" / "master.key"


def environment(home, extra=None) -> dict:
    """This process's environment with $HOME moved, and nothing of the real
    user's carryon, git or rclone configuration left to find."""
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(("CARRYON", "XDG_", "GIT_", "RCLONE_"))}
    env["HOME"] = str(home)
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["RCLONE_CONFIG"] = str(home / "no-rclone.conf")
    env.update(extra or {})
    return env


@pytest.fixture
def machines(tmp_path):
    """Make machines by name, each with a home of its own, sharing `extra` env."""
    made = {}

    def make(name, extra=None) -> Machine:
        home = tmp_path / name
        home.mkdir(exist_ok=True)
        made[name] = Machine(home, environment(home, extra))
        return made[name]

    return make


# --- what a home holds -------------------------------------------------------


def dashed(cwd) -> str:
    """Claude Code's directory name for a project: every non-alphanumeric is '-'."""
    return re.sub(r"[^A-Za-z0-9]", "-", str(cwd))


def jsonl(*records) -> str:
    return "".join(json.dumps(r) + "\n" for r in records)


def claude_session(home, project, uuid, *said) -> pathlib.Path:
    cwd = str(home / project)
    folder = home / ".claude" / "projects" / dashed(cwd)
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / f"{uuid}.jsonl"
    path.write_text(jsonl({"type": "meta", "cwd": cwd, "sessionId": uuid},
                          *({"type": "user", "cwd": cwd, "text": t} for t in said)))
    return path


def claude_memory(home, project) -> pathlib.Path:
    return home / ".claude" / "projects" / dashed(home / project) / "memory" / "MEMORY.md"


def codex_rollout(home, project, said="why does the build fail?") -> pathlib.Path:
    cwd = str(home / project)
    day = home / ".codex" / "sessions" / "2026" / "05" / "08"
    day.mkdir(parents=True, exist_ok=True)

    def rec(kind, payload):
        return {"timestamp": "2026-05-08T10:21:16.920Z", "type": kind, "payload": payload}

    path = day / f"rollout-2026-05-08T11-20-05-{CODEX_UUID}.jsonl"
    path.write_text(jsonl(
        rec("session_meta", {"id": CODEX_UUID, "cwd": cwd, "cli_version": "0.128.0"}),
        rec("turn_context", {"cwd": cwd}),
        rec("event_msg", {"type": "user_message", "message": said}),
        rec("response_item", {"type": "message", "role": "user",
                              "content": [{"type": "input_text", "text": said}]}),
        rec("event_msg", {"type": "agent_message", "message": "Fixed the import."}),
    ))
    return path


def write(home, files) -> None:
    for rel, text in files.items():
        path = home / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)


def tree(root, skip=()) -> dict:
    """Every file under root, by relative path: its bytes, or where a link points."""
    found = {}
    if not root.exists():
        return found
    for path in sorted(root.rglob("*")):
        rel = path.relative_to(root).as_posix()
        if any(rel == s or rel.startswith(s + "/") for s in skip):
            continue
        if path.is_symlink():
            found[rel] = "-> " + os.readlink(path)
        elif path.is_file():
            found[rel] = path.read_bytes()
    return found


def every_record(path) -> list:
    return [json.loads(line) for line in path.read_text().splitlines() if line]


# --- Destinations ------------------------------------------------------------


def destination(kind, tmp) -> tuple:
    """A Destination spec for `init --dest`, and the env it needs."""
    if kind == "dir":
        return str(tmp / "archive"), {}
    if kind == "git":
        origin = tmp / "origin.git"
        subprocess.run(["git", "init", "--quiet", "--bare", str(origin)], check=True,
                       env={**os.environ, "GIT_CONFIG_NOSYSTEM": "1"})
        return str(origin), {}
    if not shutil.which("rclone"):
        pytest.skip("rclone is not installed")
    # A remote declared in the environment, shaped like an object store: an
    # alias rooted in a local folder, whose first path component is a bucket
    # that already exists. carryon refuses to create a bucket it was not asked
    # to, so the test makes it the way a person would (`rclone mkdir`).
    store = tmp / "store"
    (store / "bucket").mkdir(parents=True)
    return "rclone:e2e:bucket/carryon", {"RCLONE_CONFIG_E2E_TYPE": "alias",
                                         "RCLONE_CONFIG_E2E_REMOTE": str(store)}


def paired(machines, tmp, kind="dir"):
    """Machine a, initialised and pushed; machine b, joined with a's code."""
    dest, extra = destination(kind, tmp)
    a, b = machines("a", extra), machines("b", extra)
    return a, b, dest


def join(a, b, dest) -> None:
    code = PAIR_CODE.search(a.run("pair")).group(1)
    b.init(dest, "--join", code)


# --- the whole journey, over each kind of Destination ------------------------


@pytest.mark.parametrize("kind", ["dir", "git", "rclone"])
def test_a_second_machine_gets_the_setup_and_the_history(machines, tmp_path, kind):
    a, b, dest = paired(machines, tmp_path, kind)
    write(a.home, AGENT_FILES["claude-code"]["carried"])
    claude_session(a.home, "code/my_app", U1, f"edit {a.home}/code/my_app/main.py")
    own = claude_session(b.home, "work/notes", UB, "b's own work")
    own_bytes = own.read_bytes()

    a.init(dest)
    a.run("push", "--apply")
    join(a, b, dest)

    before = tree(b.home, skip=(".carryon",))
    b.run("pull")
    assert tree(b.home, skip=(".carryon",)) == before, "a pull without --apply wrote"

    b.run("pull", "--apply")

    for rel, text in AGENT_FILES["claude-code"]["carried"].items():
        assert (b.home / rel).read_text() == text, rel
    landed = b.home / ".claude" / "projects" / dashed(b.home / "code/my_app") / f"{U1}.jsonl"
    cwds = {r["cwd"] for r in every_record(landed)}
    assert cwds == {str(b.home / "code/my_app")}, "the Session was not rekeyed to b's home"
    assert str(a.home) not in landed.read_text()
    assert own.read_bytes() == own_bytes, "a pull touched b's own Session"
    b.run("status")


def test_the_archive_holds_nothing_readable(machines, tmp_path):
    a, _, dest = paired(machines, tmp_path)
    write(a.home, AGENT_FILES["claude-code"]["carried"])
    claude_session(a.home, "code/my_app", U1, "the plum tree behind the shed")
    a.init(dest)
    a.run("push", "--apply")

    stored = tree(pathlib.Path(dest))
    assert stored, "push --apply stored nothing"
    for rel, blob in stored.items():
        for plain in (str(a.home), U1, "the plum tree", "Answer briefly"):
            assert plain.encode() not in blob, f"{plain!r} readable in {rel}"
            assert plain not in rel, f"{plain!r} in the object name {rel}"


def test_sync_carries_new_sessions_both_ways_and_deletes_none(machines, tmp_path):
    a, b, dest = paired(machines, tmp_path)
    write(a.home, {".claude/settings.json": "{}"})
    claude_session(a.home, "code/app", U1, "from a")
    a.init(dest)
    a.run("push", "--apply")
    join(a, b, dest)
    b.run("pull", "--apply")

    claude_session(b.home, "code/app", U2, "from b")
    b.run("sync", "--apply")
    a.run("sync", "--apply")

    folder = a.home / ".claude" / "projects" / dashed(a.home / "code/app")
    assert sorted(p.name for p in folder.glob("*.jsonl")) == sorted([f"{U1}.jsonl", f"{U2}.jsonl"])
    assert {r["cwd"] for r in every_record(folder / f"{U2}.jsonl")} == {str(a.home / "code/app")}
    a.run("status")
    b.run("status")


# --- each agent --------------------------------------------------------------


@pytest.mark.parametrize("agent", sorted(AGENT_FILES))
def test_each_agents_setup_reaches_the_second_machine(machines, tmp_path, agent):
    a, b, dest = paired(machines, tmp_path)
    write(a.home, AGENT_FILES[agent]["carried"])
    write(a.home, AGENT_FILES[agent]["kept"])
    if agent == "cursor":
        write(a.home, {".cursor/cli-config.json": json.dumps(
            {"model": "auto", "authInfo": {"email": "someone@example.com"}})})

    a.init(dest)
    a.run("push", "--apply")
    join(a, b, dest)
    b.run("pull", "--apply")

    for rel, text in AGENT_FILES[agent]["carried"].items():
        assert (b.home / rel).read_text() == text, rel
    for rel in AGENT_FILES[agent]["kept"]:
        assert not (b.home / rel).exists(), f"{rel} should stay on the first machine"
    if agent == "cursor":
        config = json.loads((b.home / ".cursor/cli-config.json").read_text())
        assert config == {"model": "auto"}, "Cursor's authInfo travelled"


def test_a_codex_session_reaches_the_second_machine_rekeyed(machines, tmp_path):
    a, b, dest = paired(machines, tmp_path)
    write(a.home, AGENT_FILES["codex"]["carried"])
    rollout = codex_rollout(a.home, "code/app")
    a.init(dest)
    a.run("push", "--apply")
    join(a, b, dest)
    b.run("pull", "--apply")

    landed = b.home / rollout.relative_to(a.home)
    assert landed.is_file()
    meta = every_record(landed)[0]["payload"]
    assert meta["cwd"] == str(b.home / "code/app")
    assert str(a.home) not in landed.read_text()


# --- what a dry run must not do ----------------------------------------------


@pytest.mark.parametrize("argv", [
    ["push"],
    ["pull"],
    ["sync"],
    ["capture", "--out", "captured"],
    ["handover", "codex", "claude-code"],
    ["hooks", "install"],
    ["hooks", "uninstall"],
], ids=" ".join)
def test_a_command_without_apply_writes_nothing(machines, tmp_path, argv):
    a, b, dest = paired(machines, tmp_path)
    write(a.home, AGENT_FILES["claude-code"]["carried"])
    write(a.home, AGENT_FILES["codex"]["carried"])
    claude_session(a.home, "code/app", U1, "hello")
    codex_rollout(a.home, "code/app")
    a.init(dest)
    a.run("push", "--apply")
    claude_session(a.home, "code/app", U2, "not pushed yet")
    join(a, b, dest)
    b.run("pull", "--apply")
    claude_session(b.home, "code/web", UB, "not pushed yet either")

    # the lock file is how two carryon runs take turns, not a write
    skip = (".carryon/archive.lock",)
    archive = tree(pathlib.Path(dest))

    for m in (a, b):
        home = tree(m.home, skip=skip)
        m.run(*argv)
        assert tree(m.home, skip=skip) == home, f"{' '.join(argv)} wrote under {m.home.name}"
        assert tree(pathlib.Path(dest)) == archive, f"{' '.join(argv)} wrote to the Archive"


# --- getting in: pairing, recovery, refusals ----------------------------------


def test_a_pairing_code_opens_the_archive_once(machines, tmp_path):
    a, b, dest = paired(machines, tmp_path)
    c = machines("c")
    write(a.home, {".claude/settings.json": "{}"})
    a.init(dest)
    code = PAIR_CODE.search(a.run("pair")).group(1)

    b.init(dest, "--join", code)
    assert b.key_file.read_bytes() == a.key_file.read_bytes()

    c.run("init", "--dest", dest, "--key-file", "--join", code, code=1)
    c.run("init", "--dest", dest, "--key-file", "--join", "AAAA-BBBB-CCCC-DDDD", code=1)
    assert not (c.home / ".carryon").exists(), "a refused join left state behind"


def test_the_recovery_key_alone_brings_a_machine_back(machines, tmp_path):
    a, c, dest = paired(machines, tmp_path)
    write(a.home, AGENT_FILES["claude-code"]["carried"])
    claude_session(a.home, "code/app", U1, "before the laptop died")
    recovery = RECOVERY_KEY.search(a.init(dest)).group(0)
    a.run("push", "--apply")

    c.tty("init", "--recover", "--dest", dest, "--key-file", "--machine", "c",
          answers=[recovery])
    assert c.key_file.read_bytes() == a.key_file.read_bytes()
    c.run("pull", "--apply")
    assert (c.home / ".claude" / "projects" / dashed(c.home / "code/app") / f"{U1}.jsonl").is_file()


def test_a_wrong_recovery_key_sets_nothing_up(machines, tmp_path):
    a, c, dest = paired(machines, tmp_path)
    write(a.home, {".claude/settings.json": "{}"})
    real = RECOVERY_KEY.search(a.init(dest)).group(0)
    a.run("push", "--apply")
    wrong = ("A" if real[0] != "A" else "B") + real[1:]

    c.tty("init", "--recover", "--dest", dest, "--key-file", "--machine", "c",
          answers=[wrong], code=1)
    assert not c.key_file.exists()


@pytest.mark.parametrize("command", ["push", "pull", "sync", "status", "pair"])
def test_a_command_before_init_refuses_and_writes_nothing(machines, command):
    fresh = machines("fresh")
    write(fresh.home, AGENT_FILES["claude-code"]["carried"])
    before = tree(fresh.home)
    fresh.run(command, code=1)
    assert tree(fresh.home) == before


def test_init_refuses_a_machine_that_already_holds_a_key(machines, tmp_path):
    a, _, dest = paired(machines, tmp_path)
    a.init(dest)
    key = a.key_file.read_bytes()
    a.run("init", "--dest", dest, "--key-file", code=1)
    assert a.key_file.read_bytes() == key


# --- encrypt and decrypt -----------------------------------------------------


def test_a_file_encrypted_with_a_passphrase_opens_only_with_it(machines):
    m = machines("m")
    plain = m.home / "notes.txt"
    plain.write_text("only for me\n")

    m.tty("encrypt", str(plain), "--out", str(m.home / "notes.enc"),
          answers=["correct horse", "correct horse"])
    sealed = (m.home / "notes.enc").read_bytes()
    assert b"only for me" not in sealed

    m.tty("decrypt", str(m.home / "notes.enc"), "--out", str(m.home / "wrong.txt"),
          answers=["incorrect horse"], code=1)
    assert not (m.home / "wrong.txt").exists() or \
        (m.home / "wrong.txt").read_bytes() != plain.read_bytes()

    m.tty("decrypt", str(m.home / "notes.enc"), "--out", str(m.home / "back.txt"),
          answers=["correct horse"])
    assert (m.home / "back.txt").read_bytes() == plain.read_bytes()


def test_encrypt_refuses_a_passphrase_confirmed_differently(machines):
    m = machines("m")
    plain = m.home / "notes.txt"
    plain.write_text("only for me\n")
    m.tty("encrypt", str(plain), "--out", str(m.home / "notes.enc"),
          answers=["correct horse", "battery staple"], code=1)
    assert not (m.home / "notes.enc").exists()


# --- hooks -------------------------------------------------------------------


def hook_command(settings, event) -> str:
    return next(h["command"] for entry in settings["hooks"][event] for h in entry["hooks"]
                if "carryon" in h["command"])


def test_the_installed_session_end_hook_pushes_the_history(machines, tmp_path):
    a, b, dest = paired(machines, tmp_path)
    a.env["PATH"] = f"{CARRYON.parent}{os.pathsep}{a.env['PATH']}"
    settings_path = a.home / ".claude" / "settings.json"
    write(a.home, {".claude/settings.json": '{"model": "opus"}'})
    a.init(dest)
    a.run("hooks", "install", "--apply")
    settings = json.loads(settings_path.read_text())
    assert settings["model"] == "opus", "install dropped a setting it does not own"

    claude_session(a.home, "code/app", U1, "pushed by the hook")
    # exactly what Claude Code runs when a session ends
    ran = subprocess.run(["/bin/sh", "-c", hook_command(settings, "SessionEnd")],
                         env=a.env, cwd=a.home, timeout=TIMEOUT, check=False)
    assert ran.returncode == 0

    record = a.home / ".carryon" / "hook.json"
    deadline = time.monotonic() + TIMEOUT
    while not record.exists() and time.monotonic() < deadline:
        time.sleep(0.2)
    assert record.exists(), "the session-end job never finished"
    assert json.loads(record.read_text())["failed"] is None

    start = subprocess.run(["/bin/sh", "-c", hook_command(settings, "SessionStart")],
                           env=a.env, cwd=a.home, timeout=TIMEOUT, check=False)
    assert start.returncode == 0

    join(a, b, dest)
    b.run("pull", "--apply", "--category", "history")
    assert (b.home / ".claude" / "projects" / dashed(b.home / "code/app") / f"{U1}.jsonl").is_file()

    a.run("hooks", "uninstall", "--apply")
    assert json.loads(settings_path.read_text()) == {"model": "opus"}


def installed_hooks(machine, dest) -> dict:
    """machine initialised against dest, with carryon's hooks installed."""
    machine.env["PATH"] = f"{CARRYON.parent}{os.pathsep}{machine.env['PATH']}"
    write(machine.home, {".claude/settings.json": '{"model": "opus"}'})
    machine.init(dest)
    machine.run("hooks", "install", "--apply")
    return json.loads((machine.home / ".claude" / "settings.json").read_text())


def end_session(machine, settings) -> dict:
    """Run the SessionEnd hook as Claude Code would; wait for its job's record."""
    record = machine.home / ".carryon" / "hook.json"
    record.unlink(missing_ok=True)
    ran = subprocess.run(["/bin/sh", "-c", hook_command(settings, "SessionEnd")],
                         env=machine.env, cwd=machine.home, timeout=TIMEOUT, check=False)
    assert ran.returncode == 0, "a hook must never fail the agent"
    deadline = time.monotonic() + TIMEOUT
    while not record.exists() and time.monotonic() < deadline:
        time.sleep(0.2)
    assert record.exists(), "the session-end job never finished"
    return json.loads(record.read_text())


def start_session(machine, settings) -> str:
    ran = subprocess.run(["/bin/sh", "-c", hook_command(settings, "SessionStart")],
                         env=machine.env, cwd=machine.home, capture_output=True,
                         text=True, timeout=TIMEOUT, check=False)
    assert ran.returncode == 0, "a hook must never fail the agent"
    return ran.stdout


def test_a_session_end_pushes_and_never_pulls(machines, tmp_path):
    """ADR-0019: what lands from elsewhere waits to be pulled by hand, and the
    next session start says so in one line the person sees."""
    a, b, dest = paired(machines, tmp_path)
    settings = installed_hooks(a, dest)
    claude_session(a.home, "code/app", U1, "from a")
    assert end_session(a, settings)["failed"] is None
    assert start_session(a, settings) == ""

    join(a, b, dest)
    b.run("pull", "--apply")
    claude_session(b.home, "code/app", U2, "from b")
    b.run("push", "--apply")

    assert end_session(a, settings)["failed"] is None
    folder = a.home / ".claude" / "projects" / dashed(a.home / "code/app")
    assert not (folder / f"{U2}.jsonl").exists(), "a session end pulled"
    message = json.loads(start_session(a, settings))
    assert set(message) == {"systemMessage"}
    assert "carryon" in message["systemMessage"]


@pytest.mark.skipif(os.geteuid() == 0, reason="root writes through any mode")
def test_a_session_end_whose_push_fails_says_so_at_the_next_start(machines, tmp_path):
    a, _, dest = paired(machines, tmp_path)
    settings = installed_hooks(a, dest)
    claude_session(a.home, "code/app", U1, "cannot be pushed")
    # a Destination that reads but takes no writes
    folders = [pathlib.Path(dest), *(p for p in pathlib.Path(dest).rglob("*") if p.is_dir())]
    for folder in folders:
        folder.chmod(0o500)
    try:
        record = end_session(a, settings)
    finally:
        for folder in folders:
            folder.chmod(0o700)
    assert record["failed"], "the failure was not recorded"
    assert "systemMessage" in json.loads(start_session(a, settings))
    # status reads, so it succeeds; the failed push is a line in it
    a.run("status")

    # once the Destination takes writes again, the fix the line names works
    a.run("sync", "--apply")
    assert end_session(a, settings)["failed"] is None
    assert start_session(a, settings) == ""


def test_hooks_install_leaves_a_settings_file_it_cannot_read_alone(machines):
    m = machines("m")
    write(m.home, {".claude/settings.json": "{ not json"})
    m.run("hooks", "install", "--apply", code=1)
    assert (m.home / ".claude/settings.json").read_text() == "{ not json"


def test_installing_the_hooks_twice_installs_them_once(machines, tmp_path):
    a, _, dest = paired(machines, tmp_path)
    first = installed_hooks(a, dest)
    a.run("hooks", "install", "--apply")
    assert json.loads((a.home / ".claude" / "settings.json").read_text()) == first


# --- handover ----------------------------------------------------------------


def test_handover_turns_a_codex_session_into_a_claude_code_one(machines):
    m = machines("m")
    write(m.home, {".claude/settings.json": "{}", ".codex/config.toml": ""})
    codex_rollout(m.home, "code/app", said="why does the build fail?")

    m.run("handover", "codex", "claude-code", "--apply")
    folder = m.home / ".claude" / "projects" / dashed(m.home / "code/app")
    made = list(folder.glob("*.jsonl"))
    assert len(made) == 1
    text = made[0].read_text()
    assert "why does the build fail?" in text
    for record in every_record(made[0]):
        assert record.get("cwd", str(m.home / "code/app")) == str(m.home / "code/app")

    once = tree(m.home)
    m.run("handover", "codex", "claude-code", "--apply")
    assert tree(m.home) == once, "a second handover wrote again"


def test_handover_adds_codex_mcp_servers_through_the_claude_command(machines):
    m = machines("m")
    calls = m.home / "claude-calls.jsonl"
    bin_dir = m.home / "bin"
    bin_dir.mkdir()
    # a stand-in for Claude Code's own CLI: records each call, succeeds
    fake = bin_dir / "claude"
    fake.write_text(f"#!{sys.executable}\nimport json, sys\n"
                    f"open({str(calls)!r}, 'a').write(json.dumps(sys.argv[1:]) + '\\n')\n")
    fake.chmod(0o755)
    m.env["PATH"] = f"{bin_dir}{os.pathsep}{m.env['PATH']}"
    write(m.home, {".claude/settings.json": "{}", ".codex/config.toml": (
        '[mcp_servers.docs]\ncommand = "npx"\nargs = ["-y", "docs-mcp"]\n\n'
        '[mcp_servers.tracker]\nurl = "https://tracker.example/mcp"\n')})

    def additions() -> dict:
        return {argv[4]: json.loads(argv[5]) for argv in every_record(calls)
                if argv[:4] == ["mcp", "add-json", "--scope", "user"]} if calls.exists() else {}

    m.run("handover", "codex", "claude-code")
    assert additions() == {}, "a dry run added an MCP server"

    m.run("handover", "codex", "claude-code", "--apply")
    assert additions() == {
        "docs": {"type": "stdio", "command": "npx", "args": ["-y", "docs-mcp"]},
        "tracker": {"type": "http", "url": "https://tracker.example/mcp"},
    }


# --- per-project memory changed on both machines -----------------------------


def test_memory_changed_on_both_machines_is_filed_then_resolved(machines, tmp_path):
    a, b, dest = paired(machines, tmp_path)
    write(a.home, {".claude/settings.json": "{}"})
    claude_session(a.home, "code/app", U1, "hello")
    mem_a = claude_memory(a.home, "code/app")
    write(a.home, {mem_a.relative_to(a.home).as_posix(): "base notes\n"})
    a.init(dest)
    a.run("push", "--apply")
    join(a, b, dest)
    b.run("pull", "--apply")
    mem_b = claude_memory(b.home, "code/app")
    assert mem_b.read_text() == "base notes\n"

    mem_a.write_text("base notes\nfrom a\n")
    mem_b.write_text("base notes\nfrom b\n")
    a.run("push", "--apply")
    # 2: the pull finished, and left something for the person to merge
    b.run("pull", "--apply", code=2)

    assert mem_b.read_text() == "base notes\nfrom b\n", "a pull overwrote a local edit"
    filed = tree(b.home / ".carryon" / "conflicts")
    assert [blob for blob in filed.values() if b"from a" in blob], "the Archive's copy was not filed"

    mem_b.write_text("base notes\nfrom a\nfrom b\n")
    b.run("resolve", "--apply", str(mem_b))
    b.run("push", "--apply")
    a.run("pull", "--apply")
    assert mem_a.read_text() == "base notes\nfrom a\nfrom b\n"


# --- reading, not carrying ---------------------------------------------------


def test_capture_writes_a_directory_another_machine_can_restore_from(machines):
    m = machines("m")
    write(m.home, AGENT_FILES["claude-code"]["carried"])
    m.run("list")
    m.run("doctor")
    m.run("capture", "--out", str(m.home / "captured"), "--apply")
    captured = tree(m.home / "captured")
    assert "MANIFEST.json" in captured
    carried = {rel: text.encode() for rel, text in AGENT_FILES["claude-code"]["carried"].items()}
    assert set(carried.values()) <= set(captured.values())
