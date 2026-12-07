"""manifest.py: the one reader and writer of MANIFEST.json, and the partial-push merge.

The reader refuses any document carryon did not write, by name, rather than reading part of
it: pull restores only what a MANIFEST names, so half a document read is a restore that is
quietly short. What a refusal costs is decided by the caller (a pull skips the Setup, a partial
push stops), not here.
"""

import json
import pathlib
import sys

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from carryon import archive, authentication, entries, status  # noqa: E402
from carryon import manifest as mf  # noqa: E402
from carryon.model import Excluded  # noqa: E402

FILE = {"src": ".claude/settings.json", "dst": "claude/settings.json", "kind": "file",
        "category": "config", "note": "settings"}
SKILLS = {"src": ".claude/skills", "dst": "claude/skills", "kind": "skills",
          "category": "capability", "note": "skills", "carried": ["mine"],
          "re_resolvable": ["shared"], "external": {"linked": "~/dotfiles/skills/linked"}}


def doc(items=(FILE,), **agent) -> dict:
    return {"tool": "carryon", "version": "0.3.0", "captured_at": "2026-12-07T00:00:00+00:00",
            "source_home": "~", "categories": ["config", "capability"], "scope": "x",
            "agents": {"claude-code": {"name": "Claude Code", "verified_against": "2.0",
                                       "items": list(items), **agent}}}


def parse(document) -> "mf.Manifest | str":
    return mf.parse(json.dumps(document).encode())


def test_what_carryon_writes_reads_back_the_same():
    m = parse(doc([FILE, SKILLS], excluded=[{"path": "~/.claude/auth", "what": "a",
                                              "why": "b"}]))
    assert isinstance(m, mf.Manifest)
    assert mf.parse(mf.dumps(m)) == m
    assert m.agents["claude-code"].excluded == (Excluded("~/.claude/auth", "a", "b"),)
    assert dict(m.agents["claude-code"].items[1].external) == {
        "linked": "~/dotfiles/skills/linked"}


@pytest.mark.parametrize("document,named", [
    (b"{not json", "will not parse"),
    (["a list"], "no 'agents' object"),
    ({"agents": []}, "no 'agents' object"),
    (doc(items=[3]), "an item is not an object"),
    (doc(items=[{**FILE, "kind": "chats"}]), "kind 'chats'"),
    (doc(items=[{**FILE, "category": "history"}]), "not a Setup category"),
    (doc(items=[{**FILE, "src": 7}]), "'src' is not a string"),
    (doc(items=[{**SKILLS, "carried": "mine"}]), "'carried' is not a list of strings"),
    (doc(items=[{**SKILLS, "external": {"x": 1}}]), "'external' is not an object of strings"),
    (doc(excluded=["x"]), "an 'excluded' entry is not an object"),
    ({**doc(), "agents": {"claude-code": {"name": "x", "items": "none"}}},
     "'items' or 'excluded' is not a list"),
    ({**doc(), "agents": {"claude-code": "x"}}, "an agent's entry is not an object"),
])
def test_a_document_carryon_did_not_write_is_refused_by_name(document, named):
    out = mf.parse(document) if isinstance(document, bytes) else parse(document)
    assert isinstance(out, str), "a MANIFEST carryon never writes was read anyway"
    assert named in out


def test_a_setup_with_no_manifest_says_so(tmp_path):
    out = mf.read(tmp_path)
    assert isinstance(out, str)
    assert "MANIFEST.json will not read" in out


def test_a_partial_push_replaces_only_the_categories_it_carried():
    stored = parse(doc([FILE, SKILLS]))
    fresh = parse({**doc([{**FILE, "note": "new"}]), "categories": ["config"]})
    assert isinstance(stored, mf.Manifest) and isinstance(fresh, mf.Manifest)
    other = stored.agents["claude-code"]
    stored.agents["codex"] = other  # an agent this push did not capture

    merged = mf.merged(stored, fresh, {"config"})

    items = merged.agents["claude-code"].items
    assert [(r.kind, r.note) for r in items] == [("skills", "skills"), ("file", "new")]
    assert merged.agents["codex"] == other, "an uncaptured agent was dropped"
    assert merged.categories == ("capability", "config")


def test_neutral_spells_this_home_as_tilde_and_withholds_any_other(tmp_path):
    home = tmp_path / "home"
    outside = {**SKILLS, "external": {"a": f"{home}/dotfiles/a", "b": "/opt/elsewhere/b"}}
    m = parse({**doc([outside]), "source_home": str(home)})
    assert isinstance(m, mf.Manifest)

    neutral, withheld = mf.neutral(m, home)

    assert withheld == 1
    assert neutral.source_home == "~"
    assert dict(neutral.agents["claude-code"].items[0].external) == {
        "a": "~/dotfiles/a", "b": mf.WITHHELD}


def test_fields_carryon_never_writes_for_a_kind_are_not_carried_into_it():
    """A hand-made `file` record with a skills list: reading it into the Record would make
    the Record say something writing it back drops, so it is never read."""
    m = parse(doc([{**FILE, "carried": ["x"], "stripped_keys": ["y"]}]))
    assert isinstance(m, mf.Manifest)
    record = m.agents["claude-code"].items[0]
    assert (record.carried, record.stripped_keys) == ((), ())
    assert mf.parse(mf.dumps(m)) == m


@pytest.mark.parametrize("size", [-1, True, "12", 1.5])
def test_an_index_session_length_that_is_not_one_is_refused(size):
    out = entries.typed_entry("sessions", None, {
        "object": "o", "agent": "a", "tree_hash": "t", "main_size": size})
    assert isinstance(out, str)
    assert "main_size" in out


def test_a_session_with_no_recorded_length_is_not_called_behind():
    """status compares a local main Transcript with the Index's length and digest. An entry
    that records no length says nothing about which side is behind, and must not read as 0."""
    entry = entries.typed_entry("sessions", None, {
        "object": "o", "agent": "a", "tree_hash": "t", "main_sha256": "f" * 64})
    assert isinstance(entry, entries.HistoryEntry) and entry.main is not None
    assert entry.main.size is None
    assert "main_size" not in entries.entry_json(entry), "an unrecorded length was invented"
    assert status._behind_by_index(entry, b'{"n":1}\n') is False


@pytest.mark.parametrize("catalogue,entry", [
    ("setups", {"pushed_at": "p", "stamp": "s", "signed_by": {"k": 1}}),
    ("projects", {"object": "o", "agent": "a", "tree_hash": "t", "machine": "m",
                  "pushed_at": "p", "cwd": "~/later", "main_size": 3}),
    ("sessions", {"object": "o", "agent": "a", "tree_hash": "t", "machine": "m",
                  "pushed_at": "p", "cwd": "~/w", "main_path": "x.jsonl",
                  "main_sha256": "f" * 64, "main_size": 3, "later": [1]}),
])
def test_an_index_entry_seals_back_every_field_it_was_read_with(catalogue, entry):
    """A newer carryon's fields survive this one's push: the Index is sealed whole, so a field
    dropped here is gone for the carryon that wrote it. A project's 'cwd' is one this carryon
    writes only for Sessions, so for a project it is someone else's, and kept too."""
    typed = entries.typed_entry(catalogue, None, entry)
    assert not isinstance(typed, str), typed
    assert entries.entry_json(typed) == entry


def test_an_empty_setup_stamp_vouches_for_nothing():
    """ADR-0014's freshness check compares SETUP.stamp with the Index's stamp. Two empty
    stamps are equal, so either side empty would pass a Setup no push stamped."""
    raw = json.dumps({"revision": 1, "setups": {
        "machine-a": {"pushed_at": "p", "stamp": ""}}}).encode()
    index = archive.parse_index(raw)
    assert "machine-a" not in index.setups
    assert [r.key for r in index.refused] == ["machine-a"]
    assert "empty 'stamp'" in index.refused[0].why

    assert archive.read_stamp(archive.stamp_bytes("p", "")) is None
    assert authentication._stale_stamp({"pushed_at": "p", "stamp": ""},
                                       entries.SetupEntry("p", ""))
    assert not authentication._stale_stamp({"pushed_at": "p", "stamp": "s"},
                                           entries.SetupEntry("p", "s"))


@pytest.mark.parametrize("stored,indexed,stale", [
    ("é", "s", True), ("s", "\udc80", True), ("é\udc80", "é\udc80", False)])
def test_a_stamp_that_is_not_ascii_is_compared_not_raised_on(stored, indexed, stale):
    """Both stamps are read from the Archive, and any JSON string reads: compare_digest raises
    TypeError on a str that is not ASCII, which would end a pull with a traceback."""
    assert authentication._stale_stamp({"pushed_at": "p", "stamp": stored},
                                       entries.SetupEntry("p", indexed)) is stale
