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

from carryon import entries, status  # noqa: E402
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
    assert "no MANIFEST.json" in out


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


def test_an_index_session_length_that_is_not_one_is_refused():
    out = entries.typed_entry("sessions", None, {
        "object": "o", "agent": "a", "tree_hash": "t", "main_size": -1})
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
