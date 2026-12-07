"""History behaviour: discovery, the rules a History moves by, and landing, on a fake $HOME.

The fixture Session is shaped like a real one - main Transcript at the top of
the project dir plus a <uuid>/ subtree of subagent and workflow Transcripts -
because a Session being a tree, not a file, is the fact that broke the first
design (CONTEXT.md, Session). All paths and content here are synthetic; no
real transcript material appears.
"""

import io
import json
import pathlib
import sys
import tarfile

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from carryon.entries import HistoryEntry, Main  # noqa: E402
from carryon import tars  # noqa: E402
from carryon import archive, discovery, history, rekey  # noqa: E402
from carryon.adapters import ADAPTERS  # noqa: E402

UUID_A = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
UUID_B = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
UUID_C = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"

# '_' in the cwd exercises the lossy encoding: '/' and '_' both become '-',
# so the local project dir name can only be re-derived from the cwd.
PROJ_REL = "code/snake_case_proj"

FAKE_BINARY = b"\x89PNG\r\n\x1a\n" + bytes(range(256))


def jline(obj) -> str:
    return json.dumps(obj, separators=(",", ":")) + "\n"


def build_home(tmp_path, name="home") -> pathlib.Path:
    """A fake ~ holding one realistic Claude Code project and one codex rollout."""
    home = tmp_path / name
    cwd = str(home / PROJ_REL)

    project = home / ".claude" / "projects" / rekey.encode_project_dir(cwd)
    project.mkdir(parents=True)

    # main Transcript
    (project / (UUID_A + ".jsonl")).write_text(
        jline({"cwd": cwd, "type": "meta"})
        + jline({"type": "user", "message": {"content": [
            {"text": f"edit {cwd}/main.py please"}]}}))
    # the subtree the same Session spawned
    sub = project / UUID_A / "subagents"
    (sub / "workflows" / "wf_1").mkdir(parents=True)
    (sub / "agent-x.jsonl").write_text(
        jline({"type": "agent", "note": f"ran in {cwd}/src"}))
    (sub / "workflows" / "wf_1" / "journal.jsonl").write_text(
        jline({"step": 1, "file_path": cwd + "/out.txt"}))
    # a non-UTF-8 artefact inside the Session tree
    results = project / UUID_A / "tool-results"
    results.mkdir()
    (results / "blob.bin").write_bytes(FAKE_BINARY)

    # a second Session whose Transcript records no cwd
    (project / (UUID_B + ".jsonl")).write_text(jline({"type": "meta"}))

    # per-project residue: memory, not part of any Session
    memory = project / "memory"
    memory.mkdir()
    (memory / "MEMORY.md").write_text(f"Notes live in {cwd}/notes.\n")

    # one flat codex rollout; cwd sits in the meta line's payload
    day = home / ".codex" / "sessions" / "2026" / "07" / "29"
    day.mkdir(parents=True)
    (day / f"rollout-2026-07-29T10-00-00-{UUID_C}.jsonl").write_text(
        jline({"timestamp": "2026-07-29T10:00:00Z", "type": "session_meta",
               "payload": {"id": UUID_C, "cwd": cwd}})
        + jline({"timestamp": "2026-07-29T10:00:01Z", "type": "event",
                 "payload": {"text": f"working under {cwd}"}}))
    return home


def adapters():
    return [ADAPTERS["claude-code"], ADAPTERS["codex"]]


def project_dir_rel(home) -> str:
    cwd = str(home / PROJ_REL)
    return ".claude/projects/" + rekey.encode_project_dir(cwd)


def session_by_uuid(found, uuid):
    return [s for s in found.of("sessions") if s.key == uuid][0]


def memory_of(found):
    return [r for r in found.of("projects") if r.agent == "claude-code"][0]


def packed(tree, home) -> tuple[dict, list]:
    """What a push puts in the object, and the files it would report."""
    tar_bytes, credentials = history.pack(history.members(tree, home))
    return tar_members(tar_bytes), credentials


def landing(root, home) -> history.Landing:
    return history.Landing(root, home, home / ".carryon" / "backups" / "t")


def tar_members(tar_bytes) -> dict:
    out = {}
    with tarfile.open(fileobj=io.BytesIO(tar_bytes)) as tf:
        for member in tf.getmembers():
            out[member.name] = tf.extractfile(member).read()
    return out


# --- discovery ---------------------------------------------------------------


def test_discovery_finds_the_whole_session_subtree(tmp_path):
    home = build_home(tmp_path)
    found = discovery.discover(home, adapters())

    session = session_by_uuid(found, UUID_A)
    assert session.agent == "claude-code"
    assert session.project_dir == project_dir_rel(home)
    assert session.cwd == str(home / PROJ_REL)
    assert session.main == UUID_A + ".jsonl"
    assert session.files == (
        UUID_A + ".jsonl",
        UUID_A + "/subagents/agent-x.jsonl",
        UUID_A + "/subagents/workflows/wf_1/journal.jsonl",
        UUID_A + "/tool-results/blob.bin",
    ), "a Session is a tree: every Transcript beneath the uuid belongs to it"


def test_discovery_finds_the_project_memory_keyed_by_its_cwd(tmp_path):
    home = build_home(tmp_path)
    found = discovery.discover(home, adapters())

    memory = memory_of(found)
    assert memory.project_dir == project_dir_rel(home)
    assert memory.files == ("memory/MEMORY.md",)
    assert memory.cwd == str(home / PROJ_REL), \
        "memory belongs to the project, so it takes the project's cwd"
    assert memory.key == "~/" + PROJ_REL, "keyed the same on every machine"


def test_a_session_with_no_recoverable_cwd_is_reported_not_guessed(tmp_path):
    home = build_home(tmp_path)
    found = discovery.discover(home, adapters())

    session = session_by_uuid(found, UUID_B)
    assert session.cwd is None, \
        "a sibling's cwd must not be inherited - the dir name cannot confirm it"
    assert (project_dir_rel(home) + "/" + UUID_B + ".jsonl") in found.missing_cwd


def test_discovery_reads_codex_rollouts_as_flat_sessions(tmp_path):
    home = build_home(tmp_path)
    found = discovery.discover(home, adapters())

    session = session_by_uuid(found, UUID_C)
    assert session.agent == "codex"
    assert session.project_dir == ".codex/sessions"
    assert session.cwd == str(home / PROJ_REL), \
        "codex records cwd inside the meta line's payload"
    rel = f"2026/07/29/rollout-2026-07-29T10-00-00-{UUID_C}.jsonl"
    assert session.files == (rel,)
    assert session.main == rel


def test_discovery_is_empty_when_the_agent_has_no_sessions(tmp_path):
    home = tmp_path / "bare"
    home.mkdir()
    found = discovery.discover(home, adapters())
    assert found.trees == ()
    assert found.missing_cwd == ()


def test_a_transcript_is_any_name_ending_in_jsonl_on_every_python():
    """#50: Python 3.14 stopped calling '.jsonl' a suffix of some names, and
    discovery asked the suffix. It asks the name now."""
    assert discovery.transcript_uuid(UUID_A + ".jsonl") == UUID_A
    assert discovery.transcript_uuid("x..jsonl") == "x."
    assert discovery.transcript_uuid(".jsonl") is None
    assert discovery.transcript_uuid("notes.md") is None


def test_every_discovered_tree_has_an_archive_key(tmp_path):
    home = build_home(tmp_path)
    for tree in discovery.discover(home, adapters()).trees:
        assert archive.key_refusal(tree.kind, tree.key) is None, tree


# --- members and packing ----------------------------------------------------


def test_packing_canonicalises_every_member_including_nested_ones(tmp_path):
    home = build_home(tmp_path)
    found = discovery.discover(home, adapters())
    members, _ = packed(session_by_uuid(found, UUID_A), home)

    home_bytes = str(home).encode("utf-8")
    for name, data in members.items():
        assert home_bytes not in data, f"{name} still names the pushing home"
    main = members[UUID_A + ".jsonl"].decode("utf-8")
    assert json.loads(main.splitlines()[0])["cwd"] == "~/" + PROJ_REL
    nested = members[UUID_A + "/subagents/workflows/wf_1/journal.jsonl"]
    assert json.loads(nested.decode("utf-8"))["file_path"] == \
        "~/" + PROJ_REL + "/out.txt"


def test_tar_paths_are_relative_to_the_project_dir_and_sorted(tmp_path):
    home = build_home(tmp_path)
    found = discovery.discover(home, adapters())
    tar_bytes, _ = history.pack(history.members(session_by_uuid(found, UUID_A), home))

    with tarfile.open(fileobj=io.BytesIO(tar_bytes)) as tf:
        names = [m.name for m in tf.getmembers()]
    assert names == sorted(names)
    assert names[0] == UUID_A + ".jsonl", "paths start at the project dir"
    assert not any(name.startswith((".claude", "/")) for name in names)


def test_non_utf8_members_are_carried_unchanged(tmp_path):
    home = build_home(tmp_path)
    found = discovery.discover(home, adapters())
    members, _ = packed(session_by_uuid(found, UUID_A), home)
    assert members[UUID_A + "/tool-results/blob.bin"] == FAKE_BINARY


def test_project_memory_is_canonicalised_as_text(tmp_path):
    home = build_home(tmp_path)
    members, _ = packed(memory_of(discovery.discover(home, adapters())), home)
    text = members["memory/MEMORY.md"].decode("utf-8")
    assert text == "Notes live in ~/" + PROJ_REL + "/notes.\n"


def test_a_planted_credential_is_reported_never_refused_never_redacted(tmp_path):
    home = build_home(tmp_path)
    planted = "ghp_FAKEFAKEFAKEFAKEFAKE1234"  # matches the github-token rule
    agent_x = (home / project_dir_rel(home) / UUID_A / "subagents"
               / "agent-x.jsonl")
    agent_x.write_text(agent_x.read_text()
                       + jline({"text": "echoed " + planted + " once"}))

    found = discovery.discover(home, adapters())
    members, credentials = packed(session_by_uuid(found, UUID_A), home)

    assert credentials == [UUID_A + "/subagents/agent-x.jsonl"]
    assert planted.encode() in members[UUID_A + "/subagents/agent-x.jsonl"], \
        "a History is reported and encrypted, never redacted (ADR-0001)"


def test_a_clean_session_reports_no_credentials(tmp_path):
    home = build_home(tmp_path)
    found = discovery.discover(home, adapters())
    _, credentials = packed(session_by_uuid(found, UUID_A), home)
    assert credentials == []


def test_a_file_that_vanishes_is_a_reason_not_a_raise(tmp_path):
    home = build_home(tmp_path)
    session = session_by_uuid(discovery.discover(home, adapters()), UUID_A)
    (home / session.project_dir / UUID_A / "tool-results" / "blob.bin").unlink()
    why = history.members(session, home)
    assert isinstance(why, str) and "blob.bin" in why


# --- where a Tree lands ------------------------------------------------------


def test_a_session_lands_in_the_locally_reencoded_project_dir(tmp_path):
    home_a = build_home(tmp_path, "home_a")
    found = discovery.discover(home_a, adapters())
    members = history.members(session_by_uuid(found, UUID_A), home_a)

    home_b = tmp_path / "home_b"
    home_b.mkdir()
    chats = history.chats("claude-code", ADAPTERS)
    root = history.restore_root(chats, "~/" + PROJ_REL, home_b)
    local_cwd = str(home_b / PROJ_REL)
    expected = home_b / ".claude" / "projects" / rekey.encode_project_dir(local_cwd)
    assert root == expected, "the dir name is re-derived from the cwd, never decoded"

    landed = history.land(members, {}, landing(root, home_b))
    assert len(landed.written) == 4
    main = (expected / (UUID_A + ".jsonl")).read_text()
    assert json.loads(main.splitlines()[0])["cwd"] == local_cwd
    nested = expected / UUID_A / "subagents" / "workflows" / "wf_1" / "journal.jsonl"
    assert json.loads(nested.read_text())["file_path"] == local_cwd + "/out.txt"
    assert str(home_a) not in main
    assert (expected / UUID_A / "tool-results" / "blob.bin").read_bytes() \
        == FAKE_BINARY


def test_a_codex_rollout_lands_under_its_date_tree(tmp_path):
    home_a = build_home(tmp_path, "home_a")
    found = discovery.discover(home_a, adapters())
    members = history.members(session_by_uuid(found, UUID_C), home_a)

    home_b = tmp_path / "home_b"
    home_b.mkdir()
    root = history.restore_root(history.chats("codex", ADAPTERS), "~/" + PROJ_REL, home_b)
    assert root == home_b / ".codex" / "sessions"
    history.land(members, {}, landing(root, home_b))

    restored = (root / "2026" / "07" / "29"
                / f"rollout-2026-07-29T10-00-00-{UUID_C}.jsonl")
    meta_line = json.loads(restored.read_text().splitlines()[0])
    assert meta_line["payload"]["cwd"] == str(home_b / PROJ_REL)


def test_a_map_moves_a_cwd_outside_home(tmp_path):
    home_b = tmp_path / "home_b"
    home_b.mkdir()
    root = history.restore_root(history.chats("claude-code", ADAPTERS), "/data/proj",
                                home_b, (("/data", "/srv"),))
    assert root == (home_b / ".claude" / "projects"
                    / rekey.encode_project_dir("/srv/proj"))


def test_a_traversal_member_name_is_refused_before_anything_lands():
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        info = tarfile.TarInfo("../escape.jsonl")
        info.size = 2
        tf.addfile(info, io.BytesIO(b"{}"))
    assert isinstance(history.stored(buf.getvalue(), "an object"), str)


# --- the rules ---------------------------------------------------------------


def test_the_verdict_truth_table():
    """ADR-0002's union rule, then ADR-0015's Base where this machine has one."""
    a = b'{"n":1}\n'
    ab = a + b'{"n":2}\n'
    other = b'{"n":9}\n'
    assert history.verdict(a, a, None) == "same"
    assert history.verdict(a, ab, None) == "write", "the Archive's copy extends this one"
    assert history.verdict(ab, a, None) == "keep", "this machine is ahead"
    assert history.verdict(ab, other, None) == "conflict"
    assert history.verdict("absent", a, None) == "write"
    assert history.verdict("unreadable", a, None) == "conflict", \
        "a file this machine cannot read is never written over"
    # With a Base: whichever side alone moved off it wins, prefix or not.
    assert history.verdict(a, other, history.digest(a)) == "write"
    assert history.verdict(other, a, history.digest(a)) == "keep"
    assert history.verdict(ab, other, history.digest(a)) == "conflict", \
        "both moved: the prefix rule decides, and neither extends the other"


def test_behind_names_why_a_push_would_lose_something():
    a = b'{"n":1}\n'
    ab = a + b'{"n":2}\n'
    assert history.behind({"m": ab}, {"m": a}, {}) is None, "ahead: pushes"
    assert history.behind({"m": a}, {"m": ab}, {}) == history.BEHIND
    assert history.behind({"m": a}, {"m": b'{"n":9}\n'}, {}) == history.DIVERGED
    assert "x.md" in (history.behind({"m": a}, {"m": a, "x.md": a}, {}) or ""), \
        "a file only the Archive has is never deleted by a push"
    changed = history.behind({"m": a}, {"m": b"edited\n"}, {"m": history.digest(a)})
    assert changed is not None and "another machine changed m" in changed


def test_verify_checks_a_session_by_its_main_transcript():
    main = b'{"n":1}\n'
    found = {"main.jsonl": main, "sub/j.jsonl": b"x\n"}
    entry = HistoryEntry(obj="", agent="claude-code",
                         tree_hash="not what was packed - 0.2.x read twice",
                         main=Main("main.jsonl", history.digest(main), len(main)))
    assert history.verify(entry, found) is None
    assert "does not match the Index" in (history.verify(
        entry, {**found, "main.jsonl": b'{"n":0}\n'}) or "")
    assert "missing main Transcript" in (history.verify(entry, {"sub/j.jsonl": b"x\n"}) or "")


def project(tree_hash: str) -> HistoryEntry:
    return HistoryEntry(obj="", agent="claude-code", tree_hash=tree_hash)


def test_verify_checks_project_memory_by_its_tree_hash():
    found = {"MEMORY.md": b"notes\n"}
    assert history.verify(project(history.tree_hash(found)), found) is None
    assert history.verify(project(history.tree_hash({"MEMORY.md": b"old\n"})),
                          found) is not None


# --- tree_hash ---------------------------------------------------------------


def test_tree_hash_matches_the_archive_definition(tmp_path):
    home = build_home(tmp_path)
    session = session_by_uuid(discovery.discover(home, adapters()), UUID_A)
    members = history.members(session, home)

    # A clean root holding exactly the stored files must hash identically
    # under tars.tree_hash - same pairs, same encoding.
    clean = tmp_path / "clean"
    for rel, data in members.items():
        target = clean / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    assert history.tree_hash(members) == tars.tree_hash(clean)
    assert history.digests_hash({r: history.digest(d) for r, d in members.items()}) \
        == history.tree_hash(members)


def test_tree_hash_changes_when_any_member_changes(tmp_path):
    home = build_home(tmp_path)
    session = session_by_uuid(discovery.discover(home, adapters()), UUID_A)
    before = history.tree_hash(history.members(session, home))

    nested = (home / session.project_dir / UUID_A / "subagents" / "workflows"
              / "wf_1" / "journal.jsonl")
    nested.write_text(nested.read_text() + jline({"step": 2}))
    assert history.tree_hash(history.members(session, home)) != before


# --- review of #58: a directory is asked where it leads -------------------------


def _outside(tmp_path) -> pathlib.Path:
    outside = tmp_path / "outside-home"
    outside.mkdir()
    (outside / "secret.md").write_text("not this user's History\n")
    return outside


def test_a_memory_directory_linked_out_of_home_is_not_walked(tmp_path):
    home = build_home(tmp_path)
    project = home / project_dir_rel(home)
    (project / "linked").symlink_to(_outside(tmp_path))

    found = discovery.discover(home, adapters())

    assert "linked/secret.md" not in memory_of(found).files
    assert project_dir_rel(home) + "/linked" in found.withheld


def test_a_session_subtree_linked_out_of_home_is_not_walked(tmp_path):
    home = build_home(tmp_path)
    project = home / project_dir_rel(home)
    (project / (UUID_B + ".jsonl")).unlink()
    (project / (UUID_B + ".jsonl")).write_text(jline({"cwd": "/x"}))
    (project / UUID_B).symlink_to(_outside(tmp_path))

    found = discovery.discover(home, adapters())

    assert session_by_uuid(found, UUID_B).files == (UUID_B + ".jsonl",)
    assert project_dir_rel(home) + "/" + UUID_B in found.withheld


def test_a_project_directory_linked_into_carryons_state_is_not_walked(tmp_path):
    home = build_home(tmp_path)
    state = home / ".carryon"
    state.mkdir()
    (state / "config.json").write_text("{}")
    (home / ".claude" / "projects" / "-planted").symlink_to(state)

    found = discovery.discover(home, adapters())

    assert not any(t.project_dir.endswith("-planted") for t in found.trees)
    assert ".claude/projects/-planted" in found.withheld


def test_an_empty_recorded_cwd_is_no_cwd(tmp_path):
    path = tmp_path / "t.jsonl"
    path.write_text(jline({"cwd": ""}) + jline({"cwd": "/real"}))
    assert discovery.recorded_cwd(path) == "/real"


# --- review of #58: the rules refuse what they cannot vouch for ----------------


def test_verify_refuses_an_entry_that_records_no_hash():
    assert history.verify(project(""), {"MEMORY.md": b"x\n"}) is not None


def test_an_index_entry_whose_hash_is_not_a_string_is_set_aside():
    raw = json.dumps({"revision": 1, "projects": {"~/p": {"agent": "a", "tree_hash": 5}},
                      "sessions": {UUID_A: {"agent": "a", "main_sha256": ["x"]}}})
    index = archive.parse_index(raw.encode())
    assert index.projects == {} and index.sessions == {}
    assert {r.key for r in index.refused} == {"~/p", UUID_A}


def test_land_refuses_a_traversal_name_before_writing_anything(tmp_path):
    home = tmp_path / "home"
    root = home / "proj"
    root.mkdir(parents=True)
    with pytest.raises(SystemExit):
        history.land({"a.md": b"first\n", "../escape.md": b"x\n"}, {},
                     landing(root, home))
    assert not (root / "a.md").exists()
    assert not (home / "escape.md").exists()
