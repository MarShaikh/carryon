"""`carryon sync` is two one-way moves in a fixed order, and reconciles
nothing (ADR-0012).

The order is the feature: pull first, then push. Push first and a Session the
Archive is ahead on is skipped as BEHIND; the pull that follows unions it, and
the merged copy does not reach the Archive until the NEXT push - so
push-then-pull leaves the Archive a round stale at exit 0. Every test here
drives pull_cmd.sync(args, home) or the argparse table, over synthetic homes, and
asserts on what LANDED - on this machine's tree and on the Destination's -
rather than on what was printed, except where ADR-0012 makes the words
themselves the contract (the dry-run caveat, the help text's refusal to
promise a merge).

Also here: pull's own `--category` (the gap the sync design found - pull had
none), and `all` in the shared subset parsers, because sync passes
`--category` through verbatim and grows no vocabulary of its own.

Every home is synthetic (the house pattern from test_sync.build_home_a);
nothing reads the real ~/.claude, and the OS keychain is forced to the
fallback file. All transcript content is invented.
"""

import argparse
import io
import json
import os
import pathlib
import sys
import tarfile

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from carryon import archive, cli, config, keyring, rekey  # noqa: E402
from carryon.commands import common, init as init_cmd, pull as pull_cmd, push as push_cmd  # noqa: E402
from carryon.model import CATEGORIES  # noqa: E402
from carryon.destinations.directory import DirectoryDestination  # noqa: E402
# Shared helpers imported rather than re-copied: this file was born as
# roughly the fifteenth copy of ns/file_keyring, and a lagging copy is how a
# namespace that grew a flag quietly exercises commands through getattr
# defaults instead of the flag under test (hostile_archive's own warning).
from tests.hostile_archive import (author_setup, file_keyring,  # noqa: E402,F401
                                   link_home, ns, paired)
from tests.test_sync import tree_state  # noqa: E402

UUID_A = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"   # shared between machines
UUID_D = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"   # local to machine-b only
UUID_F = "ffffffff-ffff-4fff-8fff-ffffffffffff"   # Archive only: new to b

PROJ_REL = "code/app"
# The member the union and divergence cases are played out on, and the member
# only machine-b ever holds - the same shapes tests/test_pull_member_union.py
# builds, because R10 is that file's neither-extends case met by sync.
SHARED = "subagents/journal.jsonl"
LOCAL_ONLY = "local-only.jsonl"


def jline(obj) -> str:
    return json.dumps(obj, separators=(",", ":")) + "\n"


def main_lines(cwd, n) -> str:
    """A main Transcript of n lines. Re-keying rewrites the cwd both ways, so
    the prefix relation between two machines' copies survives the round trip.
    """
    text = jline({"cwd": cwd, "type": "meta"})
    for i in range(1, n):
        text += jline({"type": "user", "text": "edit {}/main.py".format(cwd),
                       "n": i})
    return text


def journal(machine, count, start=1) -> str:
    """Lines with no path in them, so canonical bytes are the bytes on disk
    and a byte-prefix on one machine is a byte-prefix on the other."""
    return "".join(jline({"from": machine, "step": i})
                   for i in range(start, start + count))


def project_root(home, rel=PROJ_REL) -> pathlib.Path:
    return (home / ".claude" / "projects"
            / rekey.encode_project_dir(str(home / rel)))


def write(path: pathlib.Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


def build_home_a(tmp_path) -> pathlib.Path:
    """The founding machine: a two-item Setup (one config, one knowledge)
    plus one Session with a journal beneath it and one bare Session."""
    home = tmp_path / "home_a"
    cwd = str(home / PROJ_REL)
    claude = home / ".claude"
    claude.mkdir(parents=True)
    (claude / "settings.json").write_text('{"model": "opus"}')
    (claude / "CLAUDE.md").write_text("Global instructions.\n")
    project = project_root(home)
    write(project / (UUID_A + ".jsonl"), main_lines(cwd, 3))
    write(project / UUID_A / SHARED, journal("machine-a", 2))
    write(project / (UUID_F + ".jsonl"),
          jline({"cwd": cwd, "type": "meta", "tag": "f"}))
    return home


def build_home_b(tmp_path) -> pathlib.Path:
    """The partner machine: a Setup of its own and one Session of its own -
    the two things a sync must respectively leave alone and publish."""
    home = tmp_path / "home_b"
    cwd = str(home / PROJ_REL)
    (home / ".claude").mkdir(parents=True)
    (home / ".claude" / "settings.json").write_text('{"model": "local"}')
    write(project_root(home) / (UUID_D + ".jsonl"),
          jline({"cwd": cwd, "type": "meta", "tag": "d"}))
    return home


def stored_session_members(dest, master, uuid) -> dict:
    """{member name: bytes} of the Archive's copy of one Session tree."""
    index = archive.load_index(dest, master)
    tar_bytes = archive.get_session(dest, master, uuid,
                                    index.sessions[uuid].obj)
    with tarfile.open(fileobj=io.BytesIO(tar_bytes)) as tar:
        return {m.name: tar.extractfile(m).read()
                for m in tar.getmembers() if m.isfile()}


def flat(text: str) -> str:
    """Lowercased with runs of whitespace collapsed, so an assertion about a
    sentence survives the line wrapping of whoever prints it."""
    return " ".join(text.lower().split())


def sync_subparser():
    """The `sync` subcommand's own parser, or a failing assertion: half the
    contract here is that the command EXISTS beside the others (R1)."""
    parser = cli.build_parser()
    subs = [action for action in parser._actions
            if isinstance(action, argparse._SubParsersAction)]
    assert len(subs) == 1
    assert "sync" in subs[0].choices, "there is no `carryon sync` subcommand"
    return parser, subs[0].choices["sync"]


@pytest.fixture
def pushed(tmp_path):
    """home_a initialised and fully pushed to a directory Destination."""
    home_a = build_home_a(tmp_path)
    dest_spec = str(tmp_path / "archive")
    init_cmd.run(ns(dest=dest_spec, machine="machine-a"), home_a)
    assert push_cmd.run(ns(apply=True), home_a) == 0
    return home_a, dest_spec


@pytest.fixture
def partner(tmp_path, pushed):
    """machine-b on the same Archive: its own Setup, its own Session, and
    none of machine-a's History yet."""
    home_a, dest_spec = pushed
    home_b = build_home_b(tmp_path)
    link_home(home_b, dest_spec, "machine-b", master_from=home_a)
    return home_b


# --- R1: the command, and pull-before-push observable in one pass -------------


def test_sync_pulls_first_then_pushes_in_one_pass(partner, tmp_path, capsys):
    """One `sync --apply` converges a Session the Archive is ahead on AND
    publishes what only this machine holds - which is only possible in the
    pull-then-push order ADR-0012 fixes.

    machine-b is level with the Archive on UUID_A's main and missing the
    journal beneath it, so push ALONE skips the Session as BEHIND ('pull
    first') - the control asserts exactly that. The pull half of the sync
    unions the journal in, at which point this machine is AHEAD (it holds a
    member the Archive does not), and the push half in the SAME run carries
    the merged tree up. Push-then-pull would have left the Archive without
    local-only.jsonl until the next day's run - the round-stale state the
    command exists to make impossible.
    """
    project = project_root(partner)
    cwd = str(partner / PROJ_REL)
    write(project / (UUID_A + ".jsonl"), main_lines(cwd, 3))
    write(project / UUID_A / LOCAL_ONLY, journal("machine-b", 1))
    capsys.readouterr()

    # The control: push on its own cannot move this Session yet. A dry run,
    # so the Archive is untouched and UUID_D is not published early.
    assert push_cmd.run(ns(apply=False, category="history"), partner) == 0
    control = capsys.readouterr().out
    assert "`carryon pull` first" in control, \
        "machine-b was not behind, so this test would prove nothing"

    code = pull_cmd.sync(ns(apply=True), partner)
    capsys.readouterr()
    assert code == 0

    # The pull half ran: the Session only the Archive held is here now.
    assert (project / (UUID_F + ".jsonl")).is_file(), \
        "a Session only the Archive held never landed"
    assert (project / UUID_A / SHARED).read_text() == \
        journal("machine-a", 2), \
        "the member this machine was behind on was never caught up"

    # And the push half ran AFTER it, in the same pass: the Archive holds
    # this machine's Session and the merged copy of the shared one.
    master = keyring.fetch_master(home=partner)
    dest = DirectoryDestination(tmp_path / "archive")
    index = archive.load_index(dest, master)
    assert UUID_D in index.sessions, \
        "the local-only Session never reached the Archive"
    stored = stored_session_members(dest, master, UUID_A)
    assert "{}/{}".format(UUID_A, LOCAL_ONLY) in stored, \
        "the Archive is a round stale: the member only this machine held " \
        "did not go up in the same sync, so the push half ran before the " \
        "pull half (ADR-0012)"
    assert "{}/{}".format(UUID_A, SHARED) in stored


# --- R2: dry-run by default, and the caveat ------------------------------------


def test_sync_without_apply_writes_nothing_and_names_the_caveat(
        partner, tmp_path, capsys):
    """Both halves plan; nothing lands under $HOME and nothing at the
    Destination. And the plan says its own limit out loud: the push half was
    planned against this machine as it stands, and a real pull can only make
    it push MORE, never less (ADR-0012 / rubric R2).
    """
    dest_root = tmp_path / "archive"
    home_before = tree_state(partner)
    dest_before = tree_state(dest_root)
    capsys.readouterr()

    assert pull_cmd.sync(ns(apply=False), partner) == 0
    out = capsys.readouterr().out

    assert tree_state(partner) == home_before, \
        "a dry-run sync wrote under $HOME"
    assert tree_state(dest_root) == dest_before, \
        "a dry-run sync wrote at the Destination"
    lowered = flat(out)
    assert "real pull" in lowered, \
        "the dry run never says the push plan is provisional on the pull: " \
        + out
    assert "carry more" in lowered or "may differ" in lowered, \
        "the caveat does not say the push half can only grow: " + out


# --- R4: a History by default, on both halves ----------------------------------


def test_a_default_sync_moves_the_history_only(partner, tmp_path, capsys):
    """No --category means `history`, for BOTH halves. The local Setup
    survives even though the Archive holds a DIFFERENT one for it (recency
    is beside the point - a Setup restore never consults it, so what this
    pins is that the leg did not run at all), and the Archive gains no
    setups/ tree from this machine.
    """
    capsys.readouterr()
    assert pull_cmd.sync(ns(apply=True), partner) == 0
    capsys.readouterr()

    # The pull half left the Setup alone - no replacement, no backup, and
    # the knowledge file the Archive carries was not laid down either.
    assert (partner / ".claude" / "settings.json").read_text() == \
        '{"model": "local"}', \
        "a default sync replaced the local Setup (ADR-0012 defaults to " \
        "history)"
    assert not (partner / ".claude" / "CLAUDE.md").exists(), \
        "a default sync laid down a Setup item"
    assert not (partner / ".carryon" / "backups").exists(), \
        "a backup was taken, so a Setup write was attempted"

    # ... while the History moved both ways.
    assert (project_root(partner) / (UUID_F + ".jsonl")).is_file(), \
        "the History half never landed, so this proves nothing"
    dest = DirectoryDestination(tmp_path / "archive")
    setups = dest.list("carryon/setups/")
    assert setups, "machine-a's Setup should still be in the Archive"
    assert all("machine-b" not in key for key in setups), \
        "a default sync published this machine's Setup"


# --- R5 + R7: --category passes through, and `all` is shared vocabulary --------


def test_sync_category_all_carries_the_setup_half_too(
        partner, tmp_path, capsys):
    """`--category all` widens both halves: the pull half replaces the Setup
    (after a backup, ADR-0002) and the push half publishes this machine's.
    sync adds no per-file exceptions inside a chosen category (R5).
    """
    capsys.readouterr()
    assert pull_cmd.sync(ns(apply=True, category="all"), partner) == 0
    capsys.readouterr()

    assert (partner / ".claude" / "settings.json").read_text() == \
        '{"model": "opus"}', "the pull half did not carry the Setup"
    assert (partner / ".claude" / "CLAUDE.md").read_text() == \
        "Global instructions.\n"
    dest = DirectoryDestination(tmp_path / "archive")
    assert "carryon/setups/machine-b.tar.enc" in \
        dest.list("carryon/setups/"), \
        "the push half did not publish this machine's Setup under " \
        "--category all"


def test_push_understands_category_all_as_push_with_no_flag(
        tmp_path, capsys):
    """R7 on the push leg: `push --category all` is a full push - both
    halves land, exactly as if no flag had been given."""
    home = build_home_a(tmp_path)
    dest_spec = str(tmp_path / "archive")
    init_cmd.run(ns(dest=dest_spec, machine="machine-a"), home)
    capsys.readouterr()

    assert push_cmd.run(ns(apply=True, category="all"), home) == 0
    capsys.readouterr()

    dest = DirectoryDestination(tmp_path / "archive")
    assert "carryon/setups/machine-a.tar.enc" in \
        dest.list("carryon/setups/"), \
        "--category all left the Setup half behind"
    assert len(dest.list("carryon/sessions/")) == 2, \
        "--category all left the History half behind"


def test_the_one_subset_parser_understands_all_for_categories_alone(
        tmp_path, capsys, monkeypatch):
    """ONE parser (common.subset - cli.py's twin is gone, because the two
    expanded 'all' differently and `capture --category all` refused a
    category the user never typed while push accepted the same flag), and
    `all` belongs to the category vocabulary alone: ADR-0012 teaches it to
    --category, and an agent registry key spelled 'all' must stay
    selectable the day an adapter claims it.
    """
    assert common.subset("all", CATEGORIES, "category") is None, \
        "None is the one spelling of 'everything' every gate already reads"
    assert not hasattr(cli, "_parse_subset"), \
        "the twin parser is back, and two parsers is how 'all' broke once"

    with pytest.raises(SystemExit) as exc:
        common.subset("all", {"claude-code": None}, "agent")
    assert "unknown agent" in str(exc.value), \
        "--agent all was quietly rewritten from a refusal into everything"

    # `capture --category all` captures a whole Setup - the caller that had
    # the broken answer under the twin (history is pushed, not captured).
    home = tmp_path / "home"
    (home / ".claude").mkdir(parents=True)
    (home / ".claude" / "settings.json").write_text('{"model": "opus"}')
    monkeypatch.setattr(pathlib.Path, "home", staticmethod(lambda: home))
    out = tmp_path / "captured"
    assert cli.main(["capture", "--out", str(out), "--category", "all",
                     "--apply"]) == 0
    assert (out / "claude" / "settings.json").is_file()
    capsys.readouterr()


def test_a_subset_that_names_nothing_is_refused_not_read(tmp_path):
    """'' and ',' are what an unset shell variable joins to. Empty used to
    mean everything to one parser and an empty SET to the other - every leg
    gated off, exit 0, nothing carried in either direction - and a wrapper
    deserves a sentence, not whichever of those the command consulted."""
    for value in ("", ",", "  ,  "):
        with pytest.raises(SystemExit) as exc:
            common.subset(value, CATEGORIES, "category")
        assert "names nothing" in str(exc.value)

    home = tmp_path / "home"
    home.mkdir()
    with pytest.raises(SystemExit) as exc:
        pull_cmd.sync(ns(apply=False, category=""), home)
    assert "names nothing" in str(exc.value), \
        "an empty --category on sync silently became the history default"


# --- R10: a landed divergence does not stop the push half ----------------------


def test_sync_runs_the_push_half_past_a_landed_divergence_and_exits_non_zero(
        pushed, tmp_path, capsys):
    """The neither-extends case (built the way tests/test_pull_member_union.py
    builds it): the pull half files the Archive's copy under
    ~/.carryon/conflicts/ and returns non-zero. sync carries on past that
    RETURN - one divergent Session must not block the publication of
    everything else - and its own exit code is the max of the halves
    (ADR-0012: a raise propagates, a return does not stop the run).
    """
    home_a, dest_spec = pushed
    home_b = build_home_b(tmp_path)
    link_home(home_b, dest_spec, "machine-b", master_from=home_a)
    project = project_root(home_b)
    cwd = str(home_b / PROJ_REL)
    # Behind on the main (a strict byte-prefix authorises the replacement),
    # divergent on the journal beneath it: neither copy extends the other.
    write(project / (UUID_A + ".jsonl"), main_lines(cwd, 1))
    write(project / UUID_A / SHARED, journal("machine-b", 40))
    capsys.readouterr()

    code = pull_cmd.sync(ns(apply=True), home_b)
    capsys.readouterr()

    aside = (home_b / ".carryon" / "conflicts" / UUID_A / UUID_A / SHARED)
    assert aside.is_file(), \
        "the divergence never landed, so this test proves nothing"
    assert (project / UUID_A / SHARED).read_text() == \
        journal("machine-b", 40), "the local copy did not survive"

    # The push half still ran: the Session only this machine holds is in
    # the Archive's catalogue.
    master = keyring.fetch_master(home=home_b)
    index = archive.load_index(DirectoryDestination(tmp_path / "archive"),
                               master)
    assert UUID_D in index.sessions, \
        "a divergence in the pull half blocked the push half (ADR-0012 " \
        "says sync continues past a non-zero return)"

    # And the divergence is an exit code: max of the halves, and the pull
    # half landed one under --apply, so 2 (ADR-0012's `2 if apply else 1`).
    assert code == 2


# --- R11: the flags -------------------------------------------------------------


def test_sync_takes_exactly_apply_and_category(capsys):
    """--map and --force stay pull-only, --agent stays push/capture-only.
    Anyone needing those uses the halves directly (ADR-0012)."""
    parser, _sub = sync_subparser()

    ok = parser.parse_args(["sync", "--apply", "--category", "history"])
    assert ok.apply is True
    assert ok.category == "history"

    for argv in (["sync", "--map", "/a=/b"],
                 ["sync", "--force"],
                 ["sync", "--agent", "claude-code"]):
        with pytest.raises(SystemExit):
            parser.parse_args(argv)
        capsys.readouterr()  # argparse prints its usage line; swallow it


# --- R12: the words -------------------------------------------------------------


def test_sync_help_says_a_session_extended_on_two_machines_is_not_merged(
        capsys):
    """ADR-0012 requires the help text to say what sync does NOT do: resume
    one Session on two machines at once and neither transcript is a prefix of
    the other - that divergence is filed, reported, and stays. A command
    called sync that quietly fails to converge is worse than no command.
    """
    parser, sub = sync_subparser()
    text = flat(sub.format_help() + " " + parser.format_help())
    assert "merge" in text, \
        "sync's help never mentions merging at all: " + text
    assert ("not merge" in text or "never merge" in text
            or "not merged" in text or "never merged" in text), \
        "sync's help does not say a divergent Session is NOT merged: " + text
    assert "session" in text


# --- R6: pull gains --category --------------------------------------------------


def test_pull_category_history_restores_sessions_and_skips_the_setup_leg(
        partner, capsys):
    """`pull --category history --apply` lays the Sessions down and leaves
    the local Setup untouched - and the report SAYS the Setup leg was
    skipped because no setup category was chosen, rather than leaving the
    user to infer it from a missing line.
    """
    capsys.readouterr()
    assert pull_cmd.run(ns(apply=True, category="history"), partner) == 0
    out = capsys.readouterr().out

    assert (project_root(partner) / (UUID_F + ".jsonl")).is_file(), \
        "the History was not restored"
    assert (partner / ".claude" / "settings.json").read_text() == \
        '{"model": "local"}', \
        "pull --category history replaced the local Setup"
    assert not (partner / ".claude" / "CLAUDE.md").exists()
    assert not (partner / ".carryon" / "backups").exists(), \
        "a backup was taken, so a Setup write was attempted"
    setup_lines = [line for line in out.splitlines()
                   if "setup" in line.lower()]
    assert setup_lines, "the report says nothing about the Setup leg at all"
    assert any("categor" in line.lower() for line in setup_lines), \
        "the report does not tie the skipped Setup leg to the chosen " \
        "categories: " + out


def test_pull_category_knowledge_restores_only_knowledge_items(
        partner, capsys):
    """The Setup leg restores only the stored MANIFEST items whose `category`
    is in the chosen set (items carry one - capture.py:453): the knowledge
    file lands, the config file does not, and `history` was not chosen so
    the Session legs do not run.
    """
    capsys.readouterr()
    assert pull_cmd.run(ns(apply=True, category="knowledge"), partner) == 0
    capsys.readouterr()

    assert (partner / ".claude" / "CLAUDE.md").read_text() == \
        "Global instructions.\n", "the knowledge item never landed"
    assert (partner / ".claude" / "settings.json").read_text() == \
        '{"model": "local"}', \
        "a config item was restored under --category knowledge"
    assert not (project_root(partner) / (UUID_F + ".jsonl")).exists(), \
        "the Session legs ran although history was not chosen"


# --- what the review of this branch found, pinned -----------------------------
#
# Each of these is a defect the first review round confirmed by driving the
# code; the fix and the test arrived together, so a revert fails by name.


def test_sync_publishes_past_a_pull_that_finished_short(partner, tmp_path,
                                                        capsys):
    """One corrupt stored object used to be a SystemExit at the END of pull -
    after everything else had landed - and under sync that raise meant the
    push half never ran, on every run, so this machine's own Sessions were
    never published again. A finished pull now flags the shortfall in its
    exit code instead, and sync carries on past a RETURN (ADR-0012)."""
    dest = DirectoryDestination(tmp_path / "archive")
    session_key = dest.list("carryon/sessions/")[0]
    dest.write(session_key, b"not what a key holder sealed")
    capsys.readouterr()

    assert pull_cmd.sync(ns(apply=True), partner) == 2
    out = capsys.readouterr().out

    assert ("1 object in the Archive couldn't be opened - push again from "
            "a machine that still has them:") in out
    assert "Pushing to " in out, \
        "the push half never ran past the finished-short pull"
    index = archive.load_index(dest, keyring.fetch_master(home=partner))
    assert UUID_D in index.sessions, \
        "this machine's own Session was never published"


def test_a_setup_only_pull_ignores_history_catalogue_damage(pushed, tmp_path,
                                                            capsys):
    """Index refusals count towards the exit status only when the leg they
    starve actually ran: a --category knowledge pull was told to ignore the
    session catalogues, and an exit status over entries it was told to
    ignore is a status a script learns to ignore - and, under sync, one
    that used to stop the push half over a leg nobody asked for."""
    home_a, dest_spec = pushed
    from tests.test_index_replay import edit_index
    edit_index(home_a, tmp_path / "archive", lambda raw: raw["sessions"].update(
        {"bad-entry-no-machine-can-read": 42}))
    home_b = build_home_b(tmp_path)
    link_home(home_b, dest_spec, "machine-b", master_from=home_a)
    capsys.readouterr()

    assert pull_cmd.run(ns(apply=True, category="knowledge"), home_b) == 0, \
        "a Setup-only pull flagged damage in a catalogue it was told to skip"
    assert "could not read" not in capsys.readouterr().out

    assert pull_cmd.run(ns(apply=True), home_b) == 2, \
        "the default pull stopped flagging the same damage"
    assert "could not read" in capsys.readouterr().out


def test_a_manifest_category_carryon_does_not_know_refuses_the_setup(paired, capsys):
    """The category field comes off the stored MANIFEST, beside src and dst.
    Unhashable was a raw TypeError out of a pull whose History had already
    landed; malformed-but-hashable was an item silently dropped, and a
    silently missing settings file is the exact outcome the refused list
    exists to prevent.

    The door changed and the reader did not. It used to be reached through
    ADR-0004's: an Archive whose Index is ABSENT restored its sole unvouched
    Setup and read that manifest as-is. ADR-0014 closed that - a push needs
    the master key and a keyed push writes the Index, so an Archive with a
    Setup and no Index record is refused rather than restored (see
    test_index_trust and test_index_replay, where that refusal is pinned).

    So the manifest now arrives the way every manifest arrives: out of a
    sealed object, written by a key holder. That does not make these shapes
    unreachable, it makes them ordinary - a `category` an older or newer
    carryon wrote, or a key holder's own mistake - and a shape this carryon
    does not know must still be named rather than dropped or raised. It is
    the same move `authentication._index_setup_entry` makes one module over.
    """
    author_setup(
        paired.dest_root, "machine-a",
        [dict(src=".claude/settings.local.json",
              dst="claude/settings.local.json", kind="file",
              category=["config"], note="unhashable"),
         dict(src=".claude/CLAUDE.md", dst="claude/CLAUDE.md", kind="file",
              category="Config", note="wrong case"),
         dict(src=".claude/keybindings.json", dst="claude/keybindings.json",
              kind="file", category="config", note="honest")],
        files={"claude/settings.local.json": "{}\n",
               "claude/CLAUDE.md": "planted\n",
               "claude/keybindings.json": '{"ok": true}\n'})
    capsys.readouterr()

    code = pull_cmd.run(ns(apply=True, category="config"), paired.home_b)
    out = capsys.readouterr().out

    # One parser reads the MANIFEST (docs/simplify-plan.md, abstraction 3): a
    # category it does not know makes the document one carryon did not
    # write, so the Setup is refused by name and nothing from it lands -
    # rather than half of it, under a filter that cannot honestly apply.
    assert code == 2, "a refused Setup must show in the exit code"
    assert "Setup: not restored" in out and "not a Setup category" in out, \
        "a malformed category was not named"
    assert not (paired.home_b / ".claude" / "keybindings.json").exists(), \
        "part of a MANIFEST carryon could not read was restored"


SETUP_NOT_SYNCED = "Setup: not synced - `carryon push` and `pull` carry it"


def test_a_default_sync_names_the_setup_it_leaves_once(partner, capsys):
    """A Setup leg that merely vanishes reads as a sync that quietly carried
    it, so it is named - once, in the push half's Setup line, and as what
    sync does rather than as a category nobody chose."""
    for apply in (False, True):
        capsys.readouterr()
        assert pull_cmd.sync(ns(apply=apply), partner) == 0
        out = capsys.readouterr().out
        lines = out.splitlines()
        assert lines.count(SETUP_NOT_SYNCED) == 1, out
        assert "no Setup category was chosen" not in out, out
        pushing = next(i for i, line in enumerate(lines)
                       if "push to " in line or line.startswith("Pushing to "))
        assert lines.index(SETUP_NOT_SYNCED) == pushing + 2, out
        assert lines[lines.index(SETUP_NOT_SYNCED) + 1].startswith(
            "History: "), out


def test_sync_history_says_the_same(partner, capsys):
    capsys.readouterr()
    assert pull_cmd.sync(ns(apply=True, category="history"), partner) == 0
    assert capsys.readouterr().out.splitlines().count(SETUP_NOT_SYNCED) == 1


def test_the_halves_alone_keep_their_own_line(partner, capsys):
    for half in (pull_cmd.run, push_cmd.run):
        capsys.readouterr()
        half(ns(apply=True, category="history"), partner)
        out = capsys.readouterr().out
        assert "Setup: skipped - no Setup category was chosen" in out, out
        assert SETUP_NOT_SYNCED not in out, out


def test_the_dry_run_caveat_is_honest_when_the_setup_travels(partner, capsys):
    """'a real pull can only make it push more, never less' is TRUE of a
    History union and FALSE under --category all: the pull's Setup leg
    replaces same-named local files before the push half captures the disk,
    so the real push can publish different Setup content than the plan
    showed. Each half-set gets the sentence that is true of it."""
    capsys.readouterr()
    assert pull_cmd.sync(ns(apply=False), partner) in (0, 1)
    history_only = capsys.readouterr().out
    assert "can only carry more" in history_only
    assert "can replace Setup files" not in history_only

    assert pull_cmd.sync(ns(apply=False, category="all"), partner) in (0, 1, 2)
    widened = capsys.readouterr().out
    assert "can replace Setup files" in widened, \
        "the widened dry run kept the History-only reassurance"
    assert "can only carry more" not in widened.split("sync dry run")[1].split(
        "Dry run: would push")[0]


def test_a_map_given_as_a_tuple_is_read_like_a_list():
    """argparse gives a repeated flag as a list; a caller building the Namespace may not."""
    assert common.texts(argparse.Namespace(map=("/a=/b",)), "map") == ["/a=/b"]
    assert common.texts(argparse.Namespace(map=["/a=/b"]), "map") == ["/a=/b"]
    assert common.texts(argparse.Namespace(), "map") is None
