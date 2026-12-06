"""fs: who holds a path (ADR-0007), the one writer, and carryon's own state files."""

import errno
import os
import pathlib
import sys

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from carryon import fs  # noqa: E402
from tests.timeouts import time_limit  # noqa: E402


@pytest.fixture
def home(tmp_path) -> pathlib.Path:
    """A fake ~ with one real file, one dotfiles-linked file, and one linked directory."""
    home = tmp_path / "home"
    claude = home / ".claude"
    claude.mkdir(parents=True)
    (claude / "settings.json").write_text('{"model": "opus"}')
    dotfiles = tmp_path / "dotfiles"
    (dotfiles / "claude").mkdir(parents=True)
    (dotfiles / "claude" / "CLAUDE.md").write_text("lives in the repo")
    (claude / "CLAUDE.md").symlink_to(dotfiles / "claude" / "CLAUDE.md")
    (dotfiles / "codex").mkdir()
    (dotfiles / "codex" / "config.json").write_text("{}")
    (home / ".codex").symlink_to(dotfiles / "codex")  # stow's whole-directory habit
    (claude / "dangling.md").symlink_to(tmp_path / "nowhere")
    hard = home / ".claude" / "hard.md"
    hard.write_text("x")
    os.link(hard, dotfiles / "hard.md")
    os.mkfifo(claude / "pipe")
    return home


@pytest.mark.parametrize(("rel", "held"), [
    (".claude/settings.json", None),
    (".claude/nothing.json", None),
    (".claude/CLAUDE.md", "dotfiles/claude/CLAUDE.md"),
    (".codex/config.json", "dotfiles/codex"),
    (".codex/brand-new.json", "dotfiles/codex"),
    (".claude/dangling.md", "nowhere"),
    (".claude/hard.md", fs.HARD_LINK_OWNER),
    (".claude/pipe", fs.NOT_ORDINARY_OWNER),
])
def test_held_by_names_whatever_else_holds_a_path(home, rel, held):
    owner = fs.held_by(home / rel, home)
    if held in (None, fs.HARD_LINK_OWNER, fs.NOT_ORDINARY_OWNER):
        assert owner == held
    else:
        assert owner is not None and owner.endswith(held)


def test_plan_splits_writes_and_force_takes_them_all(home):
    writes = [(home / ".claude/settings.json", pathlib.Path("a")),
              (home / ".claude/CLAUDE.md", pathlib.Path("b")),
              (home / ".claude/pipe", pathlib.Path("c"))]
    with time_limit(what="plan never came back from the pipe"):
        do, skip = fs.plan(writes, home, force=False)
    assert do == writes[:1]
    assert [t for t, _, _ in skip] == [home / ".claude/CLAUDE.md", home / ".claude/pipe"]
    assert fs.plan(writes, home, force=True) == (writes, [])


def test_write_owned_refuses_what_is_held_and_writes_what_is_not(home, tmp_path):
    assert fs.write_owned(home / ".claude/settings.json", b"new", home) is None
    assert (home / ".claude/settings.json").read_bytes() == b"new"
    assert "holds that name" in fs.write_owned(home / ".claude/CLAUDE.md", b"x", home)
    assert (tmp_path / "dotfiles/claude/CLAUDE.md").read_text() == "lives in the repo"
    assert fs.write_owned(home / ".claude/CLAUDE.md", b"x", home, policy="force") is None
    assert (tmp_path / "dotfiles/claude/CLAUDE.md").read_text() == "x"
    with time_limit(what="write_owned opened the pipe and blocked"):
        assert fs.write_owned(home / ".claude/pipe", b"x", home, policy="force") is not None


def test_write_owned_new_never_replaces(home):
    assert fs.write_owned(home / "fresh", b"1", home, policy="new") is None
    assert fs.write_owned(home / "fresh", b"2", home, policy="new") is not None
    assert (home / "fresh").read_bytes() == b"1"


def test_write_owned_sets_or_copies_a_mode(home, tmp_path):
    source = tmp_path / "source"
    source.write_text("s")
    source.chmod(0o751)
    assert fs.write_owned(home / "copied", b"x", home, mode=source) is None
    assert fs.write_owned(home / "set", b"x", home, mode=0o600) is None
    assert (home / "copied").stat().st_mode & 0o777 == 0o751
    assert (home / "set").stat().st_mode & 0o777 == 0o600


def test_kind_of_answers_the_same_on_every_python(tmp_path):
    """3.14's is_dir() returns False on ENAMETOOLONG where 3.13 raised (#50)."""
    assert fs.kind_of(tmp_path) == "dir"
    assert fs.kind_of(tmp_path / "absent") == "absent"
    too_long = fs.kind_of(tmp_path / ("a" * 6000))
    assert isinstance(too_long, fs.Refused)
    assert os.strerror(errno.ENAMETOOLONG) in too_long.why


def test_state_write_path_refuses_a_link_inside_the_state_directory(tmp_path):
    home = tmp_path / "home"
    (home / ".carryon").mkdir(parents=True)
    (home / ".carryon" / "git").symlink_to(tmp_path)
    assert isinstance(fs.state_write_path(home, "git", "x", directory=True), fs.Refused)
    assert fs.state_write_path(home, "staging", directory=True) == home / ".carryon/staging"
    assert (home / ".carryon/staging").is_dir()
    assert isinstance(fs.state_write_path(home, ".."), fs.Refused)


@pytest.mark.parametrize(("content", "expected"), [
    (None, None),
    (b'{"a": 1}', {"a": 1}),
    (b"{not json", "not valid UTF-8 JSON"),
    (b"\xff", "not valid UTF-8 JSON"),
    (b"[1]", "holds a list"),
])
def test_read_state_json_is_a_value_none_or_a_reason(tmp_path, content, expected):
    path = tmp_path / "state.json"
    if content is not None:
        path.write_bytes(content)
    got = fs.read_state_json(path)
    if isinstance(expected, str):
        assert isinstance(got, fs.Refused) and expected in got.why
    else:
        assert got == expected


def test_read_state_bytes_does_not_block_on_a_fifo(tmp_path):
    os.mkfifo(tmp_path / "pipe")
    with time_limit(what="read_state_bytes blocked on a fifo"):
        assert fs.read_state_bytes(tmp_path / "pipe") == fs.Refused(fs.WHY_NOT_ORDINARY)


def test_a_state_file_is_written_0600_and_never_through_a_link(tmp_path):
    (tmp_path / "elsewhere").write_text("theirs")
    (tmp_path / "link").symlink_to(tmp_path / "elsewhere")
    assert fs.write_state_bytes(tmp_path / "mine", b"x") is None
    assert (tmp_path / "mine").stat().st_mode & 0o777 == 0o600
    assert fs.write_state_bytes(tmp_path / "link", b"x") is not None
    assert (tmp_path / "elsewhere").read_text() == "theirs"
