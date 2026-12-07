"""The Base: an edit to per-project memory is an edit, not a divergence.

ADR-0002's amendment of 2026-10-17. The prefix rule assumes a file only grows,
and per-project memory does not: an agent rewrites a line of MEMORY.md in place
as often as it appends one. Under the prefix rule alone, that edit was a
divergence the moment it was made, and nothing ever ended it. Push skipped the
project and said "pull first". Pull filed the Archive's copy and kept the local
one. The next push compared against the same stored copy and skipped again.

These tests pin the three-way rule that replaces it for memory files: the
version this machine and the Archive last agreed on (the Base) decides which
side moved. They also pin the three things the Base made necessary: the binding
check of a fetched residue against the Index, the backup before a pull writes
over a local copy, and `carryon resolve`, which ends a filed divergence.

Every home here is synthetic, the OS keychain is forced to the fallback file,
and all content is invented.
"""

import dataclasses
import argparse
import hashlib
import io
import json
import pathlib
import sys
import tarfile
import types

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from carryon import archive, config, keyring, rekey, resolve, state  # noqa: E402
from carryon.commands import init as init_cmd, pull as pull_cmd, push as push_cmd  # noqa: E402
from carryon.model import Config  # noqa: E402
from carryon.destinations.directory import DirectoryDestination  # noqa: E402

UUID_1 = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
PROJ = "code/app"
NOTES = "alpha\nbeta\ngamma\n"
TODO = "one\ntwo\nthree\n"
SKIP = "\nSkipped 1 project memory rather than overwrite the Archive's copy:"


@pytest.fixture(autouse=True)
def file_keyring(monkeypatch):
    """Never let a test near the real OS keychain."""
    monkeypatch.setattr(keyring, "_backend", lambda platform=None: "file")


def jline(obj) -> str:
    return json.dumps(obj, separators=(",", ":")) + "\n"


def ns(**kw) -> argparse.Namespace:
    base = dict(dest=None, join=None, machine=None, apply=False, agent=None,
                category=None, force=False, paths=[])
    base["map"] = []
    base.update(kw)
    return argparse.Namespace(**base)


def project_dir(home) -> pathlib.Path:
    cwd = str(home / PROJ)
    return home / ".claude" / "projects" / rekey.encode_project_dir(cwd)


def memory(home) -> pathlib.Path:
    return project_dir(home) / "memory"


def build_home(tmp_path, name) -> pathlib.Path:
    home = tmp_path / name
    claude = home / ".claude"
    claude.mkdir(parents=True)
    (claude / "settings.json").write_text('{"model": "opus"}')
    cwd = str(home / PROJ)
    project = project_dir(home)
    project.mkdir(parents=True)
    (project / (UUID_1 + ".jsonl")).write_text(
        jline({"cwd": cwd, "type": "meta"})
        + jline({"type": "user", "text": "hello"}))
    return home


def linked(tmp_path, name, master_from, dest_spec, machine) -> pathlib.Path:
    """A second home sharing the master key and Destination, holding no
    memory of its own until it pulls."""
    home = build_home(tmp_path, name)
    keyring.store_master(keyring.fetch_master(home=master_from), home=home)
    cfg = Config.default()
    cfg = dataclasses.replace(cfg, destination=dest_spec)
    cfg = dataclasses.replace(cfg, machine=machine)
    config.save(cfg, home)
    return home


@pytest.fixture
def pair(tmp_path):
    """machine-a pushed two memory files, machine-b pulled them: both hold
    the same memory and both have recorded Bases for it."""
    home_a = build_home(tmp_path, "home_a")
    memory(home_a).mkdir()
    (memory(home_a) / "notes.md").write_text(NOTES)
    (memory(home_a) / "todo.md").write_text(TODO)
    dest_spec = str(tmp_path / "archive")
    init_cmd.run(ns(dest=dest_spec, machine="machine-a"), home_a)
    assert push_cmd.run(ns(apply=True), home_a) == 0
    home_b = linked(tmp_path, "home_b", home_a, dest_spec, "machine-b")
    assert pull_cmd.run(ns(apply=True), home_b) == 0
    assert (memory(home_b) / "notes.md").read_text() == NOTES
    return types.SimpleNamespace(home_a=home_a, home_b=home_b,
                                 dest_spec=dest_spec,
                                 root=tmp_path / "archive")


def open_archive(p):
    master = keyring.fetch_master(home=p.home_a)
    dest = DirectoryDestination(p.root)
    return dest, master, archive.load_index(dest, master)


def stored_memory(p) -> dict:
    """{member name: text} of the one project residue the Archive holds."""
    dest, master, index = open_archive(p)
    (cwd, meta), = index.projects.items()
    tar = archive.get_project(dest, master, cwd, meta.obj)
    with tarfile.open(fileobj=io.BytesIO(tar)) as t:
        return {m.name: t.extractfile(m).read().decode()
                for m in t.getmembers() if m.isfile()}


def residue_object(p) -> tuple:
    """(object key, sealed blob) of the stored residue."""
    dest, _master, index = open_archive(p)
    (_cwd, meta), = index.projects.items()
    return meta.obj, dest.read(meta.obj)


def bases_of(home, p) -> dict:
    state = json.loads((home / ".carryon" / "state.json").read_text())
    projects = state.get("bases", {}).get(p.dest_spec, {})
    (only,) = projects.values() if projects else ({},)
    return only


def sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def filed_copy(home, rel="memory/notes.md") -> pathlib.Path:
    return (home / ".carryon" / "conflicts" / project_dir(home).name / rel)


# --- the store -----------------------------------------------------------------


def test_push_records_a_base_for_every_memory_file_it_carries(pair):
    assert bases_of(pair.home_a, pair) == {
        "memory/notes.md": sha(NOTES), "memory/todo.md": sha(TODO)}


def test_pull_records_a_base_for_every_memory_file_it_lays_down(pair):
    assert bases_of(pair.home_b, pair) == {
        "memory/notes.md": sha(NOTES), "memory/todo.md": sha(TODO)}


def test_a_dry_run_records_no_base(tmp_path):
    home = build_home(tmp_path, "home_dry")
    memory(home).mkdir()
    (memory(home) / "notes.md").write_text(NOTES)
    init_cmd.run(ns(dest=str(tmp_path / "archive"), machine="m"), home)
    assert push_cmd.run(ns(apply=False), home) == 0
    state = home / ".carryon" / "state.json"
    assert not state.exists() or "bases" not in json.loads(state.read_text())


def test_raising_the_high_water_mark_keeps_the_bases(pair):
    """Raising the mark rewrites its Destination's entry, so Bases
    stored inside it would be wiped by every revision bump."""
    (memory(pair.home_a) / "extra.md").write_text("new note\n")
    assert push_cmd.run(ns(apply=True), pair.home_a) == 0
    assert pull_cmd.run(ns(apply=True), pair.home_b) == 0
    assert bases_of(pair.home_b, pair)["memory/notes.md"] == sha(NOTES)
    assert bases_of(pair.home_b, pair)["memory/extra.md"] == sha("new note\n")


def test_an_unchanged_push_gives_an_upgraded_machine_its_bases(pair, capsys):
    """A machine that pushed before the Base existed has none, so its first
    in-place edit would hit the bare prefix rule again. A push or pull that
    finds the project unchanged records them."""
    state_path = pair.home_a / ".carryon" / "state.json"
    state = json.loads(state_path.read_text())
    del state["bases"]
    state_path.write_text(json.dumps(state))
    assert push_cmd.run(ns(apply=True), pair.home_a) == 0
    assert bases_of(pair.home_a, pair)["memory/notes.md"] == sha(NOTES)

    (memory(pair.home_a) / "notes.md").write_text("alpha\nBETA\ngamma\n")
    capsys.readouterr()
    assert push_cmd.run(ns(apply=True), pair.home_a) == 0
    assert SKIP not in capsys.readouterr().out
    assert stored_memory(pair)["memory/notes.md"] == "alpha\nBETA\ngamma\n"


def test_a_state_file_that_will_not_read_means_no_bases_and_one_warning(
        pair, capsys):
    """Never a gate: the Base can only make carryon less cautious, so losing
    it falls back to the prefix rule, said once."""
    (pair.home_a / ".carryon" / "state.json").write_bytes(b"\xff\xfe not json")
    (memory(pair.home_a) / "notes.md").write_text("alpha\nBETA\ngamma\n")
    capsys.readouterr()
    assert push_cmd.run(ns(apply=True), pair.home_a) == 0
    out = capsys.readouterr().out
    assert SKIP in out, "an edit with no readable Base was pushed anyway"
    assert stored_memory(pair)["memory/notes.md"] == NOTES
    assert out.count("an edited memory file only travels if it adds to the "
                     "end of the other copy") == 1, \
        "the lost Bases were not said exactly once"


# --- push ------------------------------------------------------------------------


def test_an_in_place_edit_is_pushed(pair, capsys):
    """THE bug: an edit to the middle of a memory file was a permanent
    skip."""
    (memory(pair.home_a) / "notes.md").write_text("alpha\nBETA\ngamma\n")
    capsys.readouterr()
    assert push_cmd.run(ns(apply=True), pair.home_a) == 0
    out = capsys.readouterr().out
    assert SKIP not in out
    assert stored_memory(pair)["memory/notes.md"] == "alpha\nBETA\ngamma\n"
    assert bases_of(pair.home_a, pair)["memory/notes.md"] == \
        sha("alpha\nBETA\ngamma\n")


def test_push_skips_when_the_archive_moved_and_pull_first_cures_it(
        pair, capsys):
    """Per file: machine-a edits notes, machine-b edits todo. b's push would
    replace the stored tree whole, a's edit with it, so it skips. This time
    the 'pull first' it names works."""
    (memory(pair.home_a) / "notes.md").write_text("alpha\nBETA\ngamma\n")
    assert push_cmd.run(ns(apply=True), pair.home_a) == 0
    (memory(pair.home_b) / "todo.md").write_text("one\nTWO\nthree\n")
    capsys.readouterr()

    assert push_cmd.run(ns(apply=True), pair.home_b) == 0
    out = capsys.readouterr().out
    assert SKIP in out and "run `carryon pull` first" in out
    assert "memory/notes.md" in out, "the skip does not name the file"
    assert stored_memory(pair)["memory/todo.md"] == TODO

    assert pull_cmd.run(ns(apply=True), pair.home_b) == 0
    assert (memory(pair.home_b) / "notes.md").read_text() == \
        "alpha\nBETA\ngamma\n"
    assert (memory(pair.home_b) / "todo.md").read_text() == \
        "one\nTWO\nthree\n", "pull overwrote this machine's own edit"

    capsys.readouterr()
    assert push_cmd.run(ns(apply=True), pair.home_b) == 0
    assert SKIP not in capsys.readouterr().out
    assert stored_memory(pair) == {"memory/notes.md": "alpha\nBETA\ngamma\n",
                                   "memory/todo.md": "one\nTWO\nthree\n"}


def test_a_shortened_file_is_an_edit_too(pair, capsys):
    """Removing a line leaves a byte-prefix of the old file, which the prefix
    rule reads as 'behind'. With a Base, the Base decides first."""
    (memory(pair.home_a) / "notes.md").write_text("alpha\nbeta\n")
    capsys.readouterr()
    assert push_cmd.run(ns(apply=True), pair.home_a) == 0
    assert SKIP not in capsys.readouterr().out
    assert stored_memory(pair)["memory/notes.md"] == "alpha\nbeta\n"

    assert pull_cmd.run(ns(apply=True), pair.home_b) == 0
    assert (memory(pair.home_b) / "notes.md").read_text() == "alpha\nbeta\n"
    capsys.readouterr()
    assert push_cmd.run(ns(apply=True), pair.home_b) == 0
    assert SKIP not in capsys.readouterr().out


def test_an_edit_on_both_machines_is_still_a_divergence(pair, capsys):
    (memory(pair.home_a) / "notes.md").write_text("alpha\nFROM A\ngamma\n")
    assert push_cmd.run(ns(apply=True), pair.home_a) == 0
    (memory(pair.home_b) / "notes.md").write_text("alpha\nFROM B\ngamma\n")
    capsys.readouterr()

    assert push_cmd.run(ns(apply=True), pair.home_b) == 0
    assert SKIP in capsys.readouterr().out
    assert stored_memory(pair)["memory/notes.md"] == "alpha\nFROM A\ngamma\n"

    assert pull_cmd.run(ns(apply=True), pair.home_b) == 2
    out = capsys.readouterr().out
    assert "conflict" in out and "carryon resolve" in out
    assert (memory(pair.home_b) / "notes.md").read_text() == \
        "alpha\nFROM B\ngamma\n"
    assert filed_copy(pair.home_b).read_text() == "alpha\nFROM A\ngamma\n"
    assert bases_of(pair.home_b, pair)["memory/notes.md"] == sha(NOTES), \
        "a conflict moved the Base"


def test_a_file_deleted_locally_is_still_a_skip(pair, capsys):
    """Deletions are out of scope: the Base answers edits only."""
    (memory(pair.home_a) / "todo.md").unlink()
    capsys.readouterr()
    assert push_cmd.run(ns(apply=True), pair.home_a) == 0
    assert SKIP in capsys.readouterr().out
    assert stored_memory(pair)["memory/todo.md"] == TODO


# --- pull ------------------------------------------------------------------------


def test_another_machines_edit_lands_on_pull_and_the_old_copy_is_kept(
        pair, capsys):
    (memory(pair.home_a) / "notes.md").write_text("alpha\nBETA\ngamma\n")
    assert push_cmd.run(ns(apply=True), pair.home_a) == 0
    capsys.readouterr()

    assert pull_cmd.run(ns(apply=True), pair.home_b) == 0
    out = capsys.readouterr().out
    assert (memory(pair.home_b) / "notes.md").read_text() == \
        "alpha\nBETA\ngamma\n"
    rel = (memory(pair.home_b) / "notes.md").relative_to(pair.home_b)
    backups = list((pair.home_b / ".carryon" / "backups").glob(f"*/{rel}"))
    assert [b.read_text() for b in backups] == [NOTES], \
        "the copy this pull wrote over is not recoverable"
    assert "backed up" in out and "another machine's edit" in out
    assert bases_of(pair.home_b, pair)["memory/notes.md"] == \
        sha("alpha\nBETA\ngamma\n")


def test_pull_keeps_this_machines_edit_when_the_archive_did_not_move(pair):
    (memory(pair.home_b) / "notes.md").write_text("alpha\nBETA\ngamma\n")
    assert pull_cmd.run(ns(apply=True), pair.home_b) == 0
    assert (memory(pair.home_b) / "notes.md").read_text() == \
        "alpha\nBETA\ngamma\n"
    assert not filed_copy(pair.home_b).exists()


# --- the binding check -----------------------------------------------------------


def test_a_replayed_residue_is_refused_on_pull(pair, capsys):
    """Under the Base a replay would win: the local copy equals the Base and
    the replayed one does not, so pull would write superseded memory over
    current memory."""
    key, old_blob = residue_object(pair)
    (memory(pair.home_a) / "notes.md").write_text("alpha\nBETA\ngamma\n")
    assert push_cmd.run(ns(apply=True), pair.home_a) == 0
    assert pull_cmd.run(ns(apply=True), pair.home_b) == 0
    # The Index moves on past what machine-b holds, so its pull fetches -
    # and the Destination serves the first version in place of the third.
    (memory(pair.home_a) / "notes.md").write_text("alpha\nBETA\nGAMMA\n")
    assert push_cmd.run(ns(apply=True), pair.home_a) == 0
    DirectoryDestination(pair.root).write(key, old_blob)
    capsys.readouterr()

    code = pull_cmd.run(ns(apply=True), pair.home_b)
    out = capsys.readouterr().out
    assert (memory(pair.home_b) / "notes.md").read_text() == \
        "alpha\nBETA\ngamma\n", "a replayed residue overwrote current memory"
    assert code == 2
    assert "not the version the Index records" in out


def test_a_replayed_residue_is_refused_on_push(pair, capsys):
    key, old_blob = residue_object(pair)
    (memory(pair.home_a) / "notes.md").write_text("alpha\nBETA\ngamma\n")
    assert push_cmd.run(ns(apply=True), pair.home_a) == 0
    DirectoryDestination(pair.root).write(key, old_blob)
    (memory(pair.home_a) / "notes.md").write_text("alpha\nBETA\nGAMMA\n")
    capsys.readouterr()

    assert push_cmd.run(ns(apply=True), pair.home_a) == 0
    out = capsys.readouterr().out
    assert SKIP in out and "not the version the Index records" in out
    assert residue_object(pair) == (key, old_blob), \
        "push overwrote an object that is not the one the Index names"


# --- resolve ---------------------------------------------------------------------


@pytest.fixture
def diverged(pair):
    """Both machines edited notes.md; a pushed, b pulled and has a.s copy
    filed."""
    (memory(pair.home_a) / "notes.md").write_text("alpha\nFROM A\ngamma\n")
    assert push_cmd.run(ns(apply=True), pair.home_a) == 0
    (memory(pair.home_b) / "notes.md").write_text("alpha\nFROM B\ngamma\n")
    assert pull_cmd.run(ns(apply=True), pair.home_b) == 2
    assert filed_copy(pair.home_b).is_file()
    return pair


def test_resolve_with_no_paths_lists_what_is_filed(diverged, capsys):
    capsys.readouterr()
    assert resolve.run(ns(), diverged.home_b) == 0
    out = capsys.readouterr().out
    local = memory(diverged.home_b) / "notes.md"
    assert str(local.relative_to(diverged.home_b)) in out
    assert str(filed_copy(diverged.home_b)) in out


def test_resolve_ends_a_divergence_and_the_next_push_carries_the_merge(
        diverged, capsys):
    local = memory(diverged.home_b) / "notes.md"
    local.write_text("alpha\nFROM A\nFROM B\ngamma\n")   # merged by hand

    assert resolve.run(ns(paths=[str(local)]), diverged.home_b) == 0
    assert filed_copy(diverged.home_b).is_file(), "a dry run removed it"
    assert bases_of(diverged.home_b, diverged)["memory/notes.md"] == sha(NOTES)

    assert resolve.run(ns(paths=[str(local)], apply=True),
                           diverged.home_b) == 0
    assert not filed_copy(diverged.home_b).exists()
    assert bases_of(diverged.home_b, diverged)["memory/notes.md"] == \
        sha("alpha\nFROM A\ngamma\n")

    capsys.readouterr()
    assert push_cmd.run(ns(apply=True), diverged.home_b) == 0
    assert SKIP not in capsys.readouterr().out
    assert stored_memory(diverged)["memory/notes.md"] == \
        "alpha\nFROM A\nFROM B\ngamma\n"

    assert pull_cmd.run(ns(apply=True), diverged.home_a) == 0
    assert (memory(diverged.home_a) / "notes.md").read_text() == \
        "alpha\nFROM A\nFROM B\ngamma\n", "the merge did not reach machine-a"


def test_resolve_refuses_a_path_with_nothing_filed(pair):
    local = memory(pair.home_b) / "todo.md"
    with pytest.raises(SystemExit) as exc:
        resolve.run(ns(paths=[str(local)], apply=True), pair.home_b)
    assert "nothing is filed" in str(exc.value)
    assert bases_of(pair.home_b, pair)["memory/todo.md"] == sha(TODO)


def test_resolve_refuses_a_session_transcript(diverged):
    transcript = project_dir(diverged.home_b) / (UUID_1 + ".jsonl")
    with pytest.raises(SystemExit) as exc:
        resolve.run(ns(paths=[str(transcript)], apply=True),
                        diverged.home_b)
    assert "Session" in str(exc.value)
    assert filed_copy(diverged.home_b).is_file()


# --- review round: each one pinned ---------------------------------------------


def test_a_memory_file_written_mid_push_cannot_wedge_the_project(
        pair, monkeypatch, capsys):
    """tree_hash came from one read and the tar from a second. An agent
    writing between them left an Index describing bytes the object does not
    hold, and the binding check then refused that project on both legs for
    good."""
    from carryon import history
    pack = history.pack

    def racing_pack(found):
        (memory(pair.home_a) / "notes.md").write_text("written mid-push\n")
        return pack(found)
    (memory(pair.home_a) / "notes.md").write_text("alpha\nBETA\ngamma\n")
    monkeypatch.setattr(history, "pack", racing_pack)
    assert push_cmd.run(ns(apply=True), pair.home_a) == 0
    monkeypatch.setattr(history, "pack", pack)

    capsys.readouterr()
    assert push_cmd.run(ns(apply=True), pair.home_a) == 0
    assert "not the version the Index records" not in capsys.readouterr().out
    assert pull_cmd.run(ns(apply=True), pair.home_b) == 0
    assert (memory(pair.home_b) / "notes.md").read_text() == \
        "written mid-push\n"


def test_a_resolve_whose_base_cannot_be_written_resolves_nothing(diverged):
    local = memory(diverged.home_b) / "notes.md"
    (diverged.home_b / ".carryon" / "state.json").write_bytes(b"\xff not json")
    with pytest.raises(SystemExit) as exc:
        resolve.run(ns(paths=[str(local)], apply=True), diverged.home_b)
    assert "nothing was resolved" in str(exc.value)
    assert filed_copy(diverged.home_b).is_file(), \
        "the filed copy went although no Base was recorded"


def test_a_refused_write_is_not_reported_as_replaced(pair, monkeypatch,
                                                     capsys):
    from carryon import fs
    (memory(pair.home_a) / "notes.md").write_text("alpha\nBETA\ngamma\n")
    assert push_cmd.run(ns(apply=True), pair.home_a) == 0
    real = fs.write_owned
    monkeypatch.setattr(
        fs, "write_owned",
        lambda target, *a, **kw: (
            "refused for this test" if target.name == "notes.md"
            and ".carryon" not in target.parts
            else real(target, *a, **kw)))
    capsys.readouterr()
    pull_cmd.run(ns(apply=True), pair.home_b)
    out = capsys.readouterr().out
    assert "  replace  " not in out and "replaced by another" not in out
    assert (memory(pair.home_b) / "notes.md").read_text() == NOTES


def test_resolve_promotes_the_copy_pull_compared_not_the_file(diverged):
    """The filed file is an expansion of what pull compared, and expansion
    does not always run backwards. Here it is edited outright: the Base must
    still be the Archive's copy."""
    filed_copy(diverged.home_b).write_text("scribbled on\n")
    local = memory(diverged.home_b) / "notes.md"
    assert resolve.run(ns(paths=[str(local)], apply=True),
                       diverged.home_b) == 0
    assert bases_of(diverged.home_b, diverged)["memory/notes.md"] == \
        sha("alpha\nFROM A\ngamma\n")


def test_resolve_takes_a_path_spelled_with_dot_dot(diverged, monkeypatch):
    monkeypatch.chdir(memory(diverged.home_b))
    assert resolve.run(ns(paths=["../memory/notes.md"], apply=True),
                       diverged.home_b) == 0
    assert not filed_copy(diverged.home_b).exists()


def test_two_spellings_of_one_file_resolve_it_once(diverged, monkeypatch):
    monkeypatch.chdir(memory(diverged.home_b))
    local = memory(diverged.home_b) / "notes.md"
    assert resolve.run(ns(paths=["notes.md", str(local)], apply=True),
                       diverged.home_b) == 0
    assert not filed_copy(diverged.home_b).exists()


def test_resolving_two_files_in_one_run_records_both_bases(pair, capsys):
    """Review finding: the second save of one State compared against what the
    first had just written, saw no change, wrote nothing - and resolve then
    deleted the filed copy whose Base it had not recorded."""
    for name, a_text, b_text in (("notes.md", "alpha\nFROM A\n", "alpha\nFROM B\n"),
                                 ("todo.md", "- [ ] from a\n", "- [ ] from b\n")):
        (memory(pair.home_a) / name).write_text(a_text)
        (memory(pair.home_b) / name).write_text(b_text)
    assert push_cmd.run(ns(apply=True), pair.home_a) == 0
    assert pull_cmd.run(ns(apply=True), pair.home_b) == 2
    filed = state.load(pair.home_b, pair.dest_spec).filed
    (cwd, members), = filed.items()
    assert sorted(members) == ["memory/notes.md", "memory/todo.md"]
    locals_ = [memory(pair.home_b) / "notes.md", memory(pair.home_b) / "todo.md"]

    assert resolve.run(ns(paths=[str(p) for p in locals_], apply=True),
                       pair.home_b) == 0

    after = state.load(pair.home_b, pair.dest_spec)
    assert {m: after.bases[cwd][m] for m in members} == members, \
        "a resolved file's Base was not recorded"
    assert cwd not in after.filed, "the resolved files are still recorded as filed"
    assert not filed_copy(pair.home_b, "memory/todo.md").exists()


# --- review of #58: what is filed, and where a --map lands ---------------------


def filed_of(home, p) -> dict:
    state = json.loads((home / ".carryon" / "state.json").read_text())
    projects = state.get("filed_bases", {}).get(p.dest_spec, {})
    (only,) = projects.values() if projects else ({},)
    return only


def test_a_newer_copy_that_does_not_extend_the_filed_one_is_not_recorded_as_filed(
        diverged, capsys):
    """resolve takes the filed digest for the Base. Recording v2 while v1
    stayed on disk let a merge of v1 promote v2's digest, and the next push
    overwrote v2 in the Archive without a word."""
    v1 = "alpha\nFROM A\ngamma\n"
    assert filed_copy(diverged.home_b).read_text() == v1
    assert filed_of(diverged.home_b, diverged)["memory/notes.md"] == sha(v1)

    v2 = "alpha\nFROM A, AGAIN\ngamma\n"           # does not extend v1
    (memory(diverged.home_a) / "notes.md").write_text(v2)
    assert push_cmd.run(ns(apply=True), diverged.home_a) == 0
    capsys.readouterr()
    assert pull_cmd.run(ns(apply=True), diverged.home_b) == 2
    out = capsys.readouterr().out

    assert filed_copy(diverged.home_b).read_text() == v1, "the filed copy was replaced"
    assert filed_of(diverged.home_b, diverged)["memory/notes.md"] == sha(v1)
    assert "still waiting" in out, "the copy that was not filed went unnamed"

    # The user merges what is on disk and resolves: the push must not lay
    # that merge over v2, which nobody has seen.
    local = memory(diverged.home_b) / "notes.md"
    local.write_text("alpha\nFROM A\nFROM B\ngamma\n")
    assert resolve.run(ns(paths=[str(local)], apply=True), diverged.home_b) == 0
    capsys.readouterr()
    assert push_cmd.run(ns(apply=True), diverged.home_b) == 0
    assert SKIP in capsys.readouterr().out
    assert stored_memory(diverged)["memory/notes.md"] == v2


def test_a_map_lands_memory_where_it_points_even_when_the_old_copy_is_current(pair):
    """A copy elsewhere is not the copy being written into: an up-to-date
    copy at the unmapped directory used to count the mapped one unchanged."""
    old = str(pair.home_b / PROJ)
    new = str(pair.home_b / "code" / "moved")
    moved = (pair.home_b / ".claude" / "projects" / rekey.encode_project_dir(new)
             / "memory" / "notes.md")

    assert pull_cmd.run(ns(apply=True, map=[f"{old}={new}"]), pair.home_b) == 0

    assert moved.read_text() == NOTES
