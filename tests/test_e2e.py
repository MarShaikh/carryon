"""The full journey, end to end: init, push, pair, join, pull, recover.

Two fake homes with different path shapes stand in for two machines; a
directory Destination stands in for the synced folder between them. Every
transcript line is invented. This file is the regression net for the whole
pipeline: each stage asserts the promises the ADRs make - a History credential
is reported and carried (ADR-0001), the Archive names no home and no Session
UUID (ADR-0003, ADR-0006), pull unions and never deletes (ADR-0002), an
externally owned path is skipped and named (ADR-0007), and the recovery key
alone reopens the Index (ADR-0004).

Two formats are asserted here byte-wise rather than taken on trust, because
both replaced a version that round-tripped perfectly well and guarded nothing.
An Archive object is a 32-byte tag *followed by* its ciphertext, and the tag
covers the object's label, so a Destination cannot serve one Session's bytes
under another's key. A pairing code splits into six published characters that
name the object and ten that wrap the master key, so the filename anyone can
read off the Destination no longer pins the secret that opens it.

The last leg is the hostile one. Every stage above assumes the Destination
returned what carryon put there; ADR-0009 says it does not have to, and the
whole-pipeline version of that is a pull that meets three planted objects at
once and still finishes. It is here rather than in a unit suite because the
property is about the pull as a whole - what landed, what did not, and what
the report said - which no single function can be asked about.

Stage 8 is the same three rules approached from the leg nobody walked. Each
one is closed somewhere already and reachable by a second route: the state
carve-out through `capture --apply` rather than through `push`, the deleted
Index through the Setup half rather than through the History half, and
ADR-0007's deference through a link planted in an agent's project tree rather
than through a dotfiles-owned Setup file. "Closed on that leg" is not evidence
about this one, so each leg is driven end to end and asked what actually
landed.

Stage 10 is the hostile leg's opposite number: an Archive nobody attacked and
that is simply damaged, since both damages need the master key to compose. Its
question is the one a unit suite cannot ask - whether the SIZE of a refusal
matches the size of the damage. Two damaged records out of five, met in one
run, and what has to be true afterwards is that the other three landed. A leg
that names both and restores nothing is the failure this stage exists to catch,
and it is the one that reads like success in a report.
"""

import dataclasses
import argparse
import hmac
import io
import json
import os
import pathlib
import re
import subprocess
import sys
import tarfile
import types
import unicodedata

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from carryon import archive, cli, config, crypto, keyring, rekey, sync  # noqa: E402
from carryon.model import Config  # noqa: E402
from carryon.destinations.directory import DirectoryDestination  # noqa: E402
from carryon.destinations.git_repo import GitDestination  # noqa: E402
from tests.timeouts import JOURNEY_LIMIT, time_limit  # noqa: E402

U1 = "11111111-1111-4111-8111-111111111111"  # tree with subagents + workflows
U2 = "22222222-2222-4222-8222-222222222222"  # holds the planted credential
U3 = "33333333-3333-4333-8333-333333333333"  # B holds a divergent copy
UB = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"  # B's own; pull must not touch it

ALL_UUIDS = (U1, U2, U3, UB)
# A lone low surrogate: legal in a Python str, legal JSON, and six ordinary
# ASCII characters where the Destination can see it - the shape stage 10
# damages a catalogue key with, because every isinstance between the Index and
# the encode says yes to it.
LONE_SURROGATE = "\udcff"
PROJ_APP = "code/my_app"        # a cwd containing '_' (collapses in the enc)
PROJ_WEB = "code/web"
FAKE_AWS = "AKIAFAKEFAKEFAKEFAKE"  # matches the aws-access-key rule; invented
RECOVERY_KEY = r"[A-Z2-7]{4}(?:-[A-Z2-7]{4}){7}"

# A pairing code is sixteen characters in four groups of four, from an
# alphabet that omits I, L, O and U (ADR-0005): six of public locator, then
# ten of secret. Spelled out here rather than read from sync's constants, so
# a code shrinking back towards the 40-bit one this replaced stops matching
# and every stage that needs a code fails loudly.
_PAIR_CHAR = "[A-HJKMNP-TV-Z0-9]"
PAIR_CODE = r"--join ({c}{{4}}(?:-{c}{{4}}){{3}})(?!\S)".format(c=_PAIR_CHAR)
LOCATOR_CHARS = 6
CODE_CHARS = 16

# What the hostile leg plants, and what it must never see move. The "secret"
# is invented text standing in for anything worth exfiltrating; it lives at a
# path no adapter declares, so nothing but a followed link can carry it.
SECRET = "PRIVATE-KEY-BODY-INVENTED-FOR-THIS-TEST\n"
# A machine named as a terminal control sequence: CR returns to the start of
# the line and CSI 2K erases it, so an unescaped name overwrites the report
# line that was about to explain it. The name is the attacker's string and the
# report line is the safety property, which is the collision.
#
# It was a machine DIRECTORY and is now a machine's one sealed object, which is
# the only part ADR-0014 changed about it: the name still arrives through the
# listing `_setup_catalogue` reads for discovery, and a name is exactly what
# sealing cannot authenticate - there is nothing inside an object an attacker
# cannot write to disagree with the key it sits at.
ROGUE_MACHINE = "rogue\r\x1b[2K  Setup: 0 refused, nothing to see"
ROGUE_OBJECT = "carryon/setups/" + ROGUE_MACHINE + ".tar.enc"
# The second planted machine, whose name is ordinary so that it is READ rather
# than refused on sight. Its object is a link into the pulling home.
LINKED_MACHINE = "mac-c"
LINKED_OBJECT = "carryon/setups/" + LINKED_MACHINE + ".tar.enc"


@pytest.fixture(autouse=True)
def file_keyring(monkeypatch):
    """Never let a test near the real OS keychain."""
    monkeypatch.setattr(keyring, "_backend", lambda platform=None: "file")


def jline(obj) -> str:
    return json.dumps(obj, separators=(",", ":")) + "\n"


def ns(**kw) -> argparse.Namespace:
    base = dict(dest=None, join=None, machine=None, apply=False, agent=None,
                category=None, force=False)
    base["map"] = []
    base.update(kw)
    return argparse.Namespace(**base)


def build_home_a(tmp_path) -> pathlib.Path:
    """The first machine: a Setup plus three Sessions across two projects."""
    home = tmp_path / "home_a"
    cwd_app = str(home / PROJ_APP)
    cwd_web = str(home / PROJ_WEB)
    # The same directory as a shell would have recorded it. Wherever $HOME
    # has a symlink in it - /home/x -> /export/home/x, a temp dir under
    # /var -> /private/var - a Transcript ends up holding both spellings,
    # and an Archive that neutralises only the one the CLI was handed ships
    # the other verbatim.
    real_app = str((home / PROJ_APP).resolve())

    claude = home / ".claude"
    claude.mkdir(parents=True)
    (claude / "settings.json").write_text('{"model": "opus"}')
    (claude / "CLAUDE.md").write_text("Answer briefly.\n")

    # skills: one real dir (carried) and one symlink into the shared store
    store = home / ".agents" / "skills" / "shared-skill"
    store.mkdir(parents=True)
    (store / "SKILL.md").write_text("from the store\n")
    (home / ".agents" / ".skill-lock.json").write_text('{"version": 3}')
    skills = claude / "skills"
    skills.mkdir()
    (skills / "mine").mkdir()
    (skills / "mine" / "SKILL.md").write_text("authored here\n")
    (skills / "shared-skill").symlink_to(store)

    # project one: cwd contains '_'; U1 is a full tree, U2 holds the credential
    app = claude / "projects" / rekey.encode_project_dir(cwd_app)
    app.mkdir(parents=True)
    (app / (U1 + ".jsonl")).write_text(
        jline({"cwd": cwd_app, "type": "meta"})
        + jline({"type": "user", "text": f"edit {cwd_app}/main.py"})
        + jline({"type": "tool_result", "text": f"cd {real_app} && pwd"}))
    sub = app / U1 / "subagents"
    sub.mkdir(parents=True)
    (sub / "sub-1.jsonl").write_text(
        jline({"step": 1, "file_path": cwd_app + "/src/db.py"}))
    wf = app / U1 / "workflows" / "run-1"
    wf.mkdir(parents=True)
    (wf / "journal.jsonl").write_text(
        jline({"note": f"wrote {cwd_app}/out.txt"}))
    (app / (U2 + ".jsonl")).write_text(
        jline({"cwd": cwd_app, "type": "meta"})
        + jline({"type": "tool_result",
                 "text": f"env dump: AWS_ACCESS_KEY_ID={FAKE_AWS}"}))
    memory = app / "memory"
    memory.mkdir()
    (memory / "MEMORY.md").write_text(
        f"Project notes live in {cwd_app}/docs.\nHome was {home}.\n")

    # project two: the Session B will hold a divergent copy of
    web = claude / "projects" / rekey.encode_project_dir(cwd_web)
    web.mkdir(parents=True)
    (web / (U3 + ".jsonl")).write_text(
        jline({"cwd": cwd_web, "type": "meta"})
        + jline({"type": "user", "text": "ship it"}))
    return home


def build_home_b(tmp_path) -> pathlib.Path:
    """The second machine, at a different-shaped home path: one Session of
    its own, a divergent copy of U3, and a dotfiles-owned settings.json."""
    home = tmp_path / "other" / "home_b"
    cwd_own = str(home / "work/notes")
    cwd_web = str(home / PROJ_WEB)

    own = home / ".claude" / "projects" / rekey.encode_project_dir(cwd_own)
    own.mkdir(parents=True)
    (own / (UB + ".jsonl")).write_text(
        jline({"cwd": cwd_own, "type": "meta"})
        + jline({"type": "user", "text": "b's own work"}))

    web = home / ".claude" / "projects" / rekey.encode_project_dir(cwd_web)
    web.mkdir(parents=True)
    (web / (U3 + ".jsonl")).write_text(
        jline({"cwd": cwd_web, "type": "meta"})
        + jline({"type": "user", "text": "a different second line"}))

    # dotfiles-style: settings.json is a symlink into a repo carryon does
    # not own; CLAUDE.md is a plain file that pull may replace after backup
    dotfiles = home / "dotfiles"
    dotfiles.mkdir()
    (dotfiles / "settings.json").write_text('{"model": "dotfiles"}')
    (home / ".claude" / "settings.json").symlink_to(dotfiles / "settings.json")
    (home / ".claude" / "CLAUDE.md").write_text("B's old instructions.\n")
    return home


def tree_state(root) -> dict:
    root = pathlib.Path(root)
    if not root.exists():
        return {}
    state = {}
    for path in sorted(root.rglob("*")):
        rel = str(path.relative_to(root))
        if path.is_symlink():
            state[rel] = ("link", os.readlink(str(path)))
        elif path.is_file():
            state[rel] = ("file", path.read_bytes())
    return state


def home_spellings(home) -> list:
    """Every string that would name this home if the rewrite missed it.

    Resolved and unresolved (a temp dir reaches the test as /var/... and
    resolves to /private/var/...), NFC and NFD, and the dashed project-dir
    form of each. Worked out here rather than borrowed from sync._home_forms
    on purpose: the same blind spot in both would hide the leak this exists
    to catch.
    """
    forms = set()
    for base in (str(home), str(pathlib.Path(home).resolve())):
        for text in (base, unicodedata.normalize("NFC", base),
                     unicodedata.normalize("NFD", base)):
            forms.add(text)
            forms.add(rekey.encode_project_dir(text))
    return sorted(forms)


def sealed_objects(dest, master) -> list:
    """[(label, key)] for every encrypted object the Archive holds.

    Driven off the Index rather than off a listing, so an object the Index
    forgot to mention would show up as a key nobody claims.

    The Setup is in here since ADR-0014 sealed it. It has to be: this helper
    claims to name every encrypted object, and the object that arrived last is
    the one a whole-Archive assertion would quietly stop covering - which is
    how `test_every_archive_object_is_sealed_to_its_own_label` would go on
    passing while saying less than it used to.
    """
    index = archive.load_index(dest, master)
    objects = [(archive.INDEX_LABEL, archive.INDEX_KEY)]
    objects += [(archive.session_label(uuid), meta["object"])
                for uuid, meta in index["sessions"].items()]
    objects += [(archive.project_label(cwd), meta["object"])
                for cwd, meta in index["projects"].items()]
    objects += [(archive.setup_label(machine), archive.setup_key(machine))
                for machine in index.get("setups", {})]
    listed = set(dest.list(archive.SESSIONS_PREFIX)) \
        | set(dest.list(archive.PROJECTS_PREFIX)) \
        | set(dest.list(archive.SETUPS_PREFIX))
    assert listed == {key for _, key in objects[1:]}, \
        "the Archive holds an encrypted object the Index does not name"
    return objects


def opens_pairing_blob(blob: bytes, passphrase: str) -> bool:
    """Whether this passphrase really unwraps the pairing blob.

    Not 'openssl exited 0': the blob carries no tag (the joining machine has
    no key to check one with), so a wrong passphrase leaves about one chance
    in 256 of PKCS#7 padding that happens to validate. A payload that parses
    is the proof sync._join demands, and the only one that does not flake.
    """
    try:
        raw = crypto.unwrap_key(blob, passphrase)
        payload = json.loads(raw.decode("utf-8"))
    except (crypto.CryptoError, ValueError, UnicodeDecodeError):
        return False
    return isinstance(payload, dict) and "master" in payload


@pytest.fixture
def journey(tmp_path, capsys):
    """Stage 1-2: home A initialised and pushed to a directory Destination."""
    home_a = build_home_a(tmp_path)
    dest_spec = str(tmp_path / "archive")
    assert sync.init(ns(dest=dest_spec, machine="mac-a"), home_a) == 0
    recovery = re.search(RECOVERY_KEY, capsys.readouterr().out).group(0)
    assert (home_a / ".carryon" / "master.key").is_file(), \
        "the temp HOME uses the fallback keyring file"

    assert sync.push(ns(apply=True), home_a) == 0
    push_out = capsys.readouterr().out
    return types.SimpleNamespace(
        home_a=home_a, dest_spec=dest_spec, recovery=recovery,
        push_out=push_out, dest=DirectoryDestination(tmp_path / "archive"),
        archive_root=tmp_path / "archive")


@pytest.fixture
def joined(tmp_path, journey, capsys):
    """Stage 3-4 setup: pair on A, join as B, then give B its local History."""
    assert sync.pair(ns(), journey.home_a) == 0
    code = re.search(PAIR_CODE, capsys.readouterr().out).group(1)

    home_b = build_home_b(tmp_path)
    assert sync.init(ns(dest=journey.dest_spec, join=code, machine="box-b"),
                     home_b) == 0
    capsys.readouterr()
    journey.home_b = home_b
    journey.code = code
    return journey


# --- stage 2: push ------------------------------------------------------------


def test_history_credential_is_reported_never_refused(journey):
    out = journey.push_out
    assert ("possible secrets in 1 History file, carried encrypted "
            "(--verbose names them)") in out
    assert "REFUSED" not in out, \
        "a History hit reports and carries on (ADR-0001); refusal is for a Setup"
    assert len(journey.dest.list("carryon/sessions/")) == 3, \
        "every Session was pushed, the credential-bearing one included"


def test_archive_names_no_home_path_and_no_session_uuid(journey):
    """The whole Archive, walked as bytes: no home in any spelling, no UUID.

    Ciphertext cannot leak a home, so walking files alone would pass on an
    Archive that stored the Sessions in the clear. Every sealed object is
    therefore opened with the recovery key and searched too - the promise is
    that the *Archive* is machine-neutral (ADR-0006), not that the parts of
    it a reader cannot decrypt look innocent.
    """
    spellings = home_spellings(journey.home_a)
    for path in journey.archive_root.rglob("*"):
        if not path.is_file():
            continue
        key = path.relative_to(journey.archive_root).as_posix()
        blob = path.read_bytes()
        for uuid in ALL_UUIDS:
            assert uuid not in key, f"Session UUID leaked into key {key}"
            assert uuid.encode() not in blob, \
                f"Session UUID leaked into the bytes of {key}"
        for form in spellings:
            assert form not in key, f"home path leaked into key {key}"
            assert form.encode() not in blob, \
                f"plaintext home path leaked into {key}"

    master = crypto.parse_recovery_key(journey.recovery)
    for label, key in sealed_objects(journey.dest, master):
        plain = crypto.unseal(journey.dest.read(key), master, label)
        for form in spellings:
            assert form.encode() not in plain, \
                f"the home survived inside sealed object {label!r}"

    for prefix in (archive.SESSIONS_PREFIX, archive.PROJECTS_PREFIX):
        for key in journey.dest.list(prefix):
            assert re.fullmatch(re.escape(prefix) + r"[0-9a-f]{40}\.tar\.enc",
                                key), f"object {key} is not an hmac40 name"


def test_every_archive_object_is_sealed_to_its_own_label(journey):
    """Encrypt-then-MAC, tag first, and the tag says which object this is.

    Byte-level because 'it decrypts' is exactly what the unauthenticated
    version did too: AES-CBC is malleable and names no home for its
    ciphertext, so a Destination could serve one object's bytes under
    another object's key and have them land somewhere they were never meant
    to be. Checking that each blob refuses every *other* live label is the
    part that a seal binding the storage key instead of the identity would
    still pass, so it is checked against the labels a real push produced.
    """
    dest = journey.dest
    master = crypto.parse_recovery_key(journey.recovery)
    objects = sealed_objects(dest, master)
    assert len(objects) == 6, \
        "index, three Sessions, one project residue, one Setup"

    for label, key in objects:
        blob = dest.read(key)
        # openssl's own header marks where the ciphertext begins; finding it
        # exactly MAC_BYTES in is what pins the tag to the front.
        assert blob[crypto.MAC_BYTES:crypto.MAC_BYTES + 8] == b"Salted__", \
            f"{key} is not a tag followed by its ciphertext"
        assert crypto.unseal(blob, master, label), \
            f"{key} does not open under its own label"
        for other, _ in objects:
            if other == label:
                continue
            with pytest.raises(crypto.CryptoError) as exc:
                crypto.unseal(blob, master, other)
            assert "does not authenticate" in str(exc.value)


def test_a_real_push_leaves_the_setup_sealed_and_its_bookkeeping_intact(
        journey, tmp_path):
    """Was `test_setup_tree_is_readable_plaintext`, and ADR-0014 reverses the
    first half while leaving the second exactly as it was.

    The reversal is pinned in a unit suite already
    (test_archive::test_a_setup_is_not_readable_at_the_destination); what only
    a journey can say is that a REAL push - the whole capture, through sync,
    against a real Destination - produces the sealed shape rather than a
    staging tree somebody remembered to encrypt at the end.

    The skills bookkeeping is the half that never changed. `carried` against
    `re_resolvable` is what stops a symlinked skill being copied and a locally
    authored one being lost, and it is a fact about the capture rather than
    about storage - so it is still asserted, just from inside the seal.

    The report line is asserted here for a reason worth recording: nothing
    asserted it before. Converting it from 'Setup: pushed to setups/mac-a/
    (clean)' to the sealed key left the whole suite green, because the only
    tests that mention the line check it is ABSENT - a refused push, an
    unprobed Destination. So the one sentence a user reads on every successful
    push, carrying both the path and the word CONTEXT.md retired, was free to
    say anything at all. It is the same hole the vacuous `files_containing`
    family was, arrived at from the other side: an assertion nobody wrote
    rather than one that stopped being able to fail.
    """
    dest = journey.dest
    master = crypto.parse_recovery_key(journey.recovery)

    # The sealed key, by name, and the word that replaced 'clean': there is
    # one promise now and it is about storage, not content (ADR-0014).
    assert "Setup: pushed, encrypted (Claude Code" in \
        journey.push_out, "the push report's Setup line is not what it says"
    assert "clean" not in journey.push_out, \
        "the push report still calls something clean (CONTEXT.md retired it)"
    assert "setups/mac-a/" not in journey.push_out, \
        "the push report still names the plaintext tree ADR-0014 removed"

    assert dest.list(archive.SETUPS_PREFIX) == ["carryon/setups/mac-a.tar.enc"], \
        "one sealed object per machine, not a browsable tree"
    blob = dest.read("carryon/setups/mac-a.tar.enc")
    assert b'{"model": "opus"}' not in blob
    assert b"settings.json" not in blob, \
        "the names have to go too, or the Destination still reads the shape"

    opened = tmp_path / "opened-setup"
    archive.get_setup(dest, master, "mac-a", opened)
    assert (opened / "claude" / "settings.json").read_bytes() == \
        b'{"model": "opus"}'
    assert (opened / "claude" / "skills" / "mine" / "SKILL.md").read_bytes() \
        == b"authored here\n"
    manifest = json.loads((opened / "MANIFEST.json").read_text())
    skills = [i for a in manifest["agents"].values() for i in a["items"]
              if i["kind"] == "skills"][0]
    assert skills["carried"] == ["mine"]
    assert skills["re_resolvable"] == ["shared-skill"]


def test_second_push_uploads_zero_new_session_objects(journey, capsys):
    keys = journey.dest.list("carryon/sessions/") \
        + journey.dest.list("carryon/projects/")
    before = {k: journey.dest.read(k) for k in keys}

    assert sync.push(ns(apply=True), journey.home_a) == 0
    out = capsys.readouterr().out

    assert journey.dest.list("carryon/sessions/") \
        + journey.dest.list("carryon/projects/") == keys
    # encryption is salted, so byte-identical objects prove no re-upload
    assert {k: journey.dest.read(k) for k in keys} == before
    assert ("History: 0 Sessions pushed (3 unchanged), "
            "0 project memories pushed (1 unchanged)") in out


# --- stage 3: pair and join ---------------------------------------------------


def test_join_hands_over_the_master_key_and_burns_the_code(joined):
    # compared as digests so a failure prints 'False' and not the key
    assert hmac.compare_digest(keyring.fetch_master(home=joined.home_b),
                               keyring.fetch_master(home=joined.home_a))
    assert joined.dest.list("carryon/pair/") == [], \
        "the pairing blob is one-time: gone after the first successful read"


def test_the_pairing_code_publishes_only_its_locator_half(journey, capsys):
    """Six characters name the blob on the Destination; ten open it.

    The object used to be named sha256(whole code) and wrapped under the
    whole code as well, so the filename anyone could read off the Destination
    pinned the very secret the 600,000-iteration wrap existed to protect.
    Independent halves are only worth anything if the published half really
    is the only one published, so this searches every key and every byte in
    the Archive for the other ten characters before checking that they, and
    nothing else, open the blob.
    """
    assert sync.pair(ns(), journey.home_a) == 0
    code = re.search(PAIR_CODE, capsys.readouterr().out).group(1)
    canon = code.replace("-", "")
    assert len(canon) == CODE_CHARS
    locator, secret = canon[:LOCATOR_CHARS], canon[LOCATOR_CHARS:]

    keys = journey.dest.list("carryon/pair/")
    assert keys == ["carryon/pair/" + locator + ".enc"]
    blob = journey.dest.read(keys[0])

    for path in journey.archive_root.rglob("*"):
        if not path.is_file():
            continue
        key = path.relative_to(journey.archive_root).as_posix()
        assert secret not in key, f"the secret half named the object {key}"
        assert secret.encode() not in path.read_bytes(), \
            f"the secret half was written into {key}"

    master = crypto.parse_recovery_key(journey.recovery)
    assert master not in blob and master.hex().encode() not in blob, \
        "the wrapped blob shows the key it is supposed to wrap"

    assert not opens_pairing_blob(blob, canon), \
        "the whole code opens the blob: the halves are not independent"
    assert not opens_pairing_blob(blob, locator)
    payload = json.loads(crypto.unwrap_key(blob, secret).decode("utf-8"))
    assert hmac.compare_digest(bytes.fromhex(payload["master"]), master), \
        "pairing hands over a different key than the recovery key derives"


# --- stage 4: pull ------------------------------------------------------------


def test_pull_lands_a_history_rekeyed_and_unions_with_b(joined, capsys):
    home_a, home_b = joined.home_a, joined.home_b
    cwd_app_b = str(home_b / PROJ_APP)
    cwd_web_b = str(home_b / PROJ_WEB)
    own = (home_b / ".claude" / "projects"
           / rekey.encode_project_dir(str(home_b / "work/notes")))
    ub_before = (own / (UB + ".jsonl")).read_bytes()
    web = home_b / ".claude" / "projects" / rekey.encode_project_dir(cwd_web_b)
    u3_before = (web / (U3 + ".jsonl")).read_bytes()

    # 2, not 0: U3 lands divergent below, and a landed divergence is
    # ADR-0012's exit code (`2 if apply else 1`).
    assert sync.pull(ns(apply=True), home_b) == 2
    out = capsys.readouterr().out

    # A's Sessions land under B's re-derived project dirs, every member
    # re-keyed - main, subagent, nested workflow journal, memory residue
    app = home_b / ".claude" / "projects" / rekey.encode_project_dir(cwd_app_b)
    lines = (app / (U1 + ".jsonl")).read_text().splitlines()
    assert json.loads(lines[0])["cwd"] == cwd_app_b
    assert json.loads(lines[2])["text"] == f"cd {cwd_app_b} && pwd", \
        "the resolved spelling of A's home came back as anything but B's"
    assert json.loads((app / U1 / "subagents" / "sub-1.jsonl")
                      .read_text())["file_path"] == cwd_app_b + "/src/db.py"
    journal = app / U1 / "workflows" / "run-1" / "journal.jsonl"
    assert json.loads(journal.read_text())["note"] == \
        f"wrote {cwd_app_b}/out.txt"
    memory = (app / "memory" / "MEMORY.md").read_text()
    assert f"{cwd_app_b}/docs" in memory
    assert str(home_a) not in memory
    # the credential travelled: reported at push, never redacted
    assert FAKE_AWS in (app / (U2 + ".jsonl")).read_text()

    # B's own Session untouched; the divergent copy kept, incoming set aside
    assert (own / (UB + ".jsonl")).read_bytes() == ub_before
    assert (web / (U3 + ".jsonl")).read_bytes() == u3_before
    conflict = home_b / ".carryon" / "conflicts" / U3 / (U3 + ".jsonl")
    assert conflict.is_file()
    assert json.loads(conflict.read_text().splitlines()[0])["cwd"] == cwd_web_b
    assert "  diverged: 1 Session - " in out

    # Setup: the dotfiles symlink is deferred to (ADR-0007) and named ...
    assert (home_b / ".claude" / "settings.json").is_symlink()
    assert (home_b / "dotfiles" / "settings.json").read_text() == \
        '{"model": "dotfiles"}'
    assert "  skipped: ~/.claude/settings.json - " in out
    # ... while the plain file was backed up, then replaced
    assert (home_b / ".claude" / "CLAUDE.md").read_text() == "Answer briefly.\n"
    backups = list((home_b / ".carryon" / "backups").iterdir())
    assert len(backups) == 1
    assert (backups[0] / ".claude" / "CLAUDE.md").read_text() == \
        "B's old instructions.\n"


def test_second_pull_is_a_no_op_on_the_agent_trees(joined, capsys):
    home_b = joined.home_b
    # 2 on both pulls: U3 is divergent and stays divergent, and each pull
    # says so in its status - ADR-0012's exit code, which is exactly what
    # keeps a loop of syncs from reading as converged when it is not.
    assert sync.pull(ns(apply=True), home_b) == 2
    capsys.readouterr()
    claude_before = tree_state(home_b / ".claude")
    conflicts_before = tree_state(home_b / ".carryon" / "conflicts")

    assert sync.pull(ns(apply=True), home_b) == 2
    out = capsys.readouterr().out

    assert tree_state(home_b / ".claude") == claude_before
    assert tree_state(home_b / ".carryon" / "conflicts") == conflicts_before
    assert "History: 0 Sessions pulled" in out


def test_a_session_served_at_another_sessions_key_is_withheld_and_flagged(
        joined, capsys):
    """The Destination decides what comes back from a key; the label decides
    whether the pull believes it.

    The Index names the object holding each Session, and that is all it can
    do - a malicious Destination answers that key with whatever it likes.
    Here it answers U2's key with U1's bytes, which every layer below the
    seal accepts: the blob is authentic, it decrypts, it unpacks. Only the
    label check knows it is the wrong Session, and it has to fire before any
    of it reaches the agent's tree. The pull FINISHES - one planted object
    is never a reason to abandon an Archive (ADR-0009) - and flags the
    shortfall in its exit code rather than a raise, so under sync the push
    half still runs (ADR-0012).
    """
    dest = joined.dest
    master = keyring.fetch_master(home=joined.home_b)
    index = archive.load_index(dest, master)
    dest.write(index["sessions"][U2]["object"],
               dest.read(index["sessions"][U1]["object"]))

    assert sync.pull(ns(apply=True), joined.home_b) == 2
    out = capsys.readouterr().out
    assert "does not authenticate" in out
    landed = list((joined.home_b / ".claude").rglob(U2 + ".jsonl"))
    assert landed == [], \
        "a Session served under another Session's key reached the tree"


def test_pushing_back_from_b_leaves_neither_machines_home_in_the_archive(
        joined, capsys):
    """The round trip: A's Sessions came down to a differently shaped home,
    were expanded against it, and go back up re-keyed again.

    One push from one machine can look machine-neutral by accident - the
    Archive holds what push wrote and nothing has been through expand yet.
    This is the version that cannot: B's home is /other/home_b, its cwds were
    rebuilt locally on pull, and what it uploads has been round-tripped. B
    pushes one Session, its own; the two it agrees with A about are not
    re-uploaded, and the divergent copy of U3 it kept is skipped rather than
    allowed to overwrite A's (ADR-0002's union rule, mirrored onto push).
    """
    # 2: U3 lands divergent - ADR-0012's exit code.
    assert sync.pull(ns(apply=True), joined.home_b) == 2
    capsys.readouterr()
    untouched = {key: joined.dest.read(key)
                 for key in joined.dest.list(archive.SESSIONS_PREFIX)}

    assert sync.push(ns(apply=True), joined.home_b) == 0
    out = capsys.readouterr().out
    assert "History: 1 Session pushed (2 unchanged, 1 skipped)" in out
    assert U3 in out, "the skipped divergent Session is named"

    master = keyring.fetch_master(home=joined.home_b)
    index = archive.load_index(joined.dest, master)
    assert set(index["sessions"]) == {U1, U2, U3, UB}
    assert set(index["setups"]) == {"mac-a", "box-b"}
    for uuid in (U1, U2):
        key = index["sessions"][uuid]["object"]
        assert joined.dest.read(key) == untouched[key], \
            f"{uuid} was re-uploaded although both machines agree on it"
    key = index["sessions"][U3]["object"]
    assert joined.dest.read(key) == untouched[key], \
        "B's divergent copy of U3 overwrote A's in the Archive"

    spellings = home_spellings(joined.home_a) + home_spellings(joined.home_b)
    for path in joined.archive_root.rglob("*"):
        if not path.is_file():
            continue
        key = path.relative_to(joined.archive_root).as_posix()
        blob = path.read_bytes()
        for form in spellings:
            assert form not in key and form.encode() not in blob, \
                f"a home path survived the round trip into {key}"
    for label, key in sealed_objects(joined.dest, master):
        plain = crypto.unseal(joined.dest.read(key), master, label)
        for form in spellings:
            assert form.encode() not in plain, \
                f"a home path survived the round trip into {label!r}"


# --- stage 5: recovery --------------------------------------------------------


def test_recovery_key_alone_reopens_the_index(journey):
    keyring.forget_master(home=journey.home_a)
    assert keyring.fetch_master(home=journey.home_a) is None
    with pytest.raises(SystemExit) as exc:
        sync.push(ns(apply=True), journey.home_a)
    assert "master key" in str(exc.value)

    master = crypto.parse_recovery_key(journey.recovery)
    index = archive.load_index(journey.dest, master)
    assert set(index["sessions"]) == {U1, U2, U3}
    assert index["setups"]["mac-a"]["pushed_at"]

    # The Index is a catalogue, not the History: 'the last resort' has to
    # mean the same key opens the Sessions it points at, seal and all.
    tar = archive.get_session(journey.dest, master, U2,
                              index["sessions"][U2]["object"])
    members = tarfile.open(fileobj=io.BytesIO(tar)).getnames()
    assert U2 + ".jsonl" in members


# --- stage 6: a hostile Destination -------------------------------------------


def plant_hostile(joined) -> pathlib.Path:
    """Three planted objects in one Archive, and the secret they are after.

    All three are things anyone with write access to the Destination can do
    with no master key at all (ADR-0009's attacker). ADR-0014 changed the list
    rather than shortening it to nothing, so it is re-derived here instead of
    re-pointed: a Setup is one sealed object, so there is no file inside one to
    replace with a link and no MANIFEST.json served in the clear to declare an
    item in. What a keyless attacker still has is whole OBJECTS - their names,
    their bytes, and which key they sit at - plus the listing those names reach
    the report through. Returns the path of the secret the link points at.
    """
    home_b, root = joined.home_b, joined.archive_root

    secret = home_b / ".ssh" / "id_ed25519"
    secret.parent.mkdir(parents=True)
    secret.write_text(SECRET)

    # (a) A whole extra machine, planted under a name the attacker chose to
    #     overwrite the report line that is about to explain it. The name is
    #     the attack: `_setup_catalogue` still reads the listing under setups/
    #     as DISCOVERY - a machine nobody can name is a machine nobody can be
    #     told about - so an attacker-chosen name still reaches the report,
    #     which is the one thing sealing did not take away from them. The
    #     bytes are garbage because they have to be: a Setup opens only under
    #     the master key, so there is nothing an attacker can put here that
    #     will unseal, and two independent things have to hold for this to
    #     lose - nothing in the Index vouches for the name, and the name is
    #     refused on its own account before anything is read at it.
    (root / ROGUE_OBJECT).write_bytes(b"not a sealed object" * 8)

    # (b) A link at an object key, aimed back into the home that is about to
    #     pull. This is where the old link went inside the plaintext tree, and
    #     an object key is the only place one can still be planted. The
    #     Destination serves the victim's own secret as a machine's Setup; the
    #     name is clean, so unlike (a) it is read rather than refused on sight,
    #     and what has to hold is that bytes which do not unseal become no
    #     restored file - and that the secret reaches neither $HOME nor the
    #     report on the way past.
    (root / LINKED_OBJECT).symlink_to(secret)

    # (c) One Session's ciphertext, one byte different. U1 sorts first of the
    #     three, so a pull that stops at a bad object stops before it has
    #     restored anything at all.
    master = keyring.fetch_master(home=home_b)
    index = archive.load_index(joined.dest, master)
    victim = index["sessions"][U1]["object"]
    blob = bytearray(joined.dest.read(victim))
    blob[-1] ^= 0xFF
    joined.dest.write(victim, bytes(blob))
    return secret


def carried_bytes(root) -> dict:
    """{relative path: bytes} for every real file under root.

    Symlinks are read as links, never through: the planted link is still
    sitting in the Archive after the pull and following it here would read
    the secret off the victim's own disk and call it a leak. What the claim
    is about is bytes carryon stored or wrote.
    """
    root = pathlib.Path(root)
    return {str(p.relative_to(root)): p.read_bytes()
            for p in sorted(root.rglob("*"))
            if p.is_file() and not p.is_symlink()}


def test_a_hostile_destination_cannot_stop_or_poison_a_pull(joined, capsys):
    """A link, an invented machine and a corrupted object, met in one pull.

    Each of the three has its own unit suite; what only this leg can ask is
    what the pull as a whole did with all three at once. The failure this
    rules out is the quiet one - an Archive that arrives short with a clean
    report - and the loud one either side of it: a traceback out of the first
    planted object, which strands a $HOME that already has half a History in
    it, and a link followed into the victim's own disk.

    The three plants were re-derived for ADR-0014 rather than re-pointed,
    because the old set reached inside a Setup: a link where a stored skill
    file belonged, and a machine DIRECTORY whose plaintext MANIFEST.json
    declared an item aimed at ~/.ssh. Neither is a thing that can be done to a
    sealed object. What a keyless Destination still holds is whole objects -
    a name, some bytes, and the key they sit at - so the plants are now a
    machine invented under a name chosen to erase the report line explaining
    it, a link planted AT an object key rather than inside a tree, and the
    byte flip, which never depended on the format at all. `plant_hostile` says
    which property each one carries.

    The pull ends at a status rather than a raise, and that is the finished
    state: everything that could land has landed by then, so an object this
    machine cannot open is a thing-to-look-at (a code) and not a refusal. So
    this asserts the report ran to its summary and that the other two
    Sessions, the residue and the honest Setup all landed first - the Setup
    included, because a pull that meets three planted objects and then quietly
    declines to restore the half nobody attacked is the same denial in a
    politer voice.
    """
    home_b = joined.home_b
    secret = plant_hostile(joined)
    cwd_app_b = str(home_b / PROJ_APP)
    cwd_web_b = str(home_b / PROJ_WEB)

    # 2, not a raise: by the end of a pull everything that could land has
    # landed, so an unopenable object is a thing-to-look-at (a code), not a
    # refusal (a raise) - and under sync the old SystemExit meant one
    # corrupt stored object stopped the push half forever (ADR-0012).
    assert sync.pull(ns(apply=True), home_b) == 2
    out = capsys.readouterr().out

    # -- it finished: the report reached its summary, and said so ------------
    # U1 is the corrupted one, so what is left is U2 new and U3 divergent -
    # spelled out rather than counted loosely, because 'the pull carried on'
    # and 'the pull carried on and restored the rest' are different claims.
    assert ("History: 1 Session pulled (0 unchanged), "
            "1 project memory pulled (0 unchanged)") in out, \
        "the pull stopped before it printed its summary"
    assert "  diverged: 1 Session - " in out
    assert "): 3 files written" in out and "  skipped: " in out
    assert "1 object in the Archive couldn't be opened" in out

    # -- all three named, none of them silently dropped ----------------------
    # The link never became a read at all: a Destination that serves a symlink
    # is refused at the transport, before the bytes behind it are opened, so
    # the victim's secret is not even loaded to be rejected later.
    assert LINKED_OBJECT in out and "a symlink, and a Destination does not " \
        "get to point carryon at a file" in out, \
        "a link planted at an object key went unmentioned"
    # The invented machine is named and loses, and nothing it carries is
    # weighed: an unvouched name cannot be the Setup this pull restores.
    assert "no master key holder pushed it" in out, \
        "the invented machine went unmentioned"
    assert U1 in out and "integrity check" in out, \
        "the corrupted Session was dropped without a word"
    assert U1 in out.split("still has them:")[1], \
        "the closing sentence stopped naming the unopenable object"

    # The attacker names the object AND the report line is the safety
    # property, so the name may not author one: no raw CR, no CSI.
    assert "\r" not in out and "\x1b" not in out, \
        "an attacker-chosen name reached the terminal unescaped"
    assert r"rogue\x0d\x1b[2K" in out, "the escaped name is not the one shown"
    assert not any(line.strip() == "Setup: 0 refused, nothing to see"
                   for line in out.splitlines()), \
        "the planted name forged a line of the report"

    # -- everything legitimate landed ---------------------------------------
    app = home_b / ".claude" / "projects" / rekey.encode_project_dir(cwd_app_b)
    u2 = (app / (U2 + ".jsonl")).read_text()
    assert json.loads(u2.splitlines()[0])["cwd"] == cwd_app_b
    assert FAKE_AWS in u2, "the Session after the corrupted one arrived short"
    assert f"{cwd_app_b}/docs" in (app / "memory" / "MEMORY.md").read_text()
    web = home_b / ".claude" / "projects" / rekey.encode_project_dir(cwd_web_b)
    assert (web / (U3 + ".jsonl")).read_text().endswith(
        "a different second line\"}\n"), "the local divergent copy was replaced"
    assert (home_b / ".carryon" / "conflicts" / U3 / (U3 + ".jsonl")).is_file()
    assert (home_b / ".claude" / "CLAUDE.md").read_text() == "Answer briefly.\n"
    assert (home_b / ".claude" / "skills" / "mine" / "SKILL.md").read_text() \
        == "authored here\n"
    assert (home_b / ".claude" / "settings.json").is_symlink(), \
        "the dotfiles link stopped being deferred to once an attack was in play"

    # ... and the corrupted one did not
    assert list((home_b / ".claude").rglob(U1 + ".jsonl")) == []
    # B's own Session is not part of this Archive and pull never deletes one
    own = (home_b / ".claude" / "projects"
           / rekey.encode_project_dir(str(home_b / "work/notes")))
    assert (own / (UB + ".jsonl")).is_file()
    backups = list((home_b / ".carryon" / "backups").iterdir())
    assert len(backups) == 1 and (backups[0] / ".claude" / "CLAUDE.md") \
        .read_text() == "B's old instructions.\n", \
        "the replaced file was not backed up first once an attack was in play"

    # -- pulling again changes nothing, and still says the same three things -
    #    A refused item leaves no half-written state for a later pull to
    #    'finish', and a Destination that cannot move the tree on the first
    #    pull must not move it on the tenth either. Only an end-to-end run can
    #    ask this: it is a statement about two pulls, not about either one.
    claude_before = tree_state(home_b / ".claude")
    assert sync.pull(ns(apply=True), home_b) == 2, \
        "the second pull stopped flagging the same damage (ADR-0012's code)"
    second = capsys.readouterr().out
    assert tree_state(home_b / ".claude") == claude_before, \
        "a second pull against the same planted Archive moved the agent tree"
    assert "History: 0 Sessions pulled" in second
    assert LINKED_OBJECT in second and "rogue" in second and U1 in second, \
        "the second pull stopped naming what the first one named"

    # -- neither the secret nor either planted machine moved ----------------
    #
    # The old leg here asserted that an ITEM declared by a planted machine
    # wrote nothing outside the paths adapters declare - ~/.ssh/authorized_keys
    # was the target. ADR-0014 took the premise: declaring an item means
    # writing a MANIFEST, a MANIFEST lives inside the sealed object, and a
    # keyless attacker cannot author one. That guard is still live against the
    # attacker who CAN - a key holder pushing malicious items - and it is
    # pinned per item in test_sync_security.py, which is why those suites
    # re-stamp every tamper with `reseal_setup`. What is left to ask here is
    # the narrower thing a keyless Destination can still try: neither planted
    # machine put a file anywhere, and the secret stayed where it was.
    assert secret.read_text() == SECRET, "the planted link was written through"
    assert not (home_b / ".claude" / "ssh").exists(), \
        "a machine no key holder pushed landed a tree in $HOME"
    assert sorted(p.name for p in
                  (home_b / ".claude" / "skills" / "mine").iterdir()) \
        == ["SKILL.md"], "a planted machine added a file beside an honest one"
    for tree in (home_b / ".claude", home_b / ".carryon"):
        for rel, data in carried_bytes(tree).items():
            assert SECRET.encode() not in data, \
                f"the secret was written into {tree.name}/{rel}"

    # -- and the next push does not carry either of them up ------------------
    assert sync.push(ns(apply=True), home_b) == 0
    capsys.readouterr()
    for key, data in carried_bytes(joined.archive_root).items():
        assert SECRET.encode() not in data, f"the secret reached {key}"
    master = keyring.fetch_master(home=home_b)

    # `sealed_objects` cannot be used here, and that is a finding rather than
    # an inconvenience. Since ADR-0014 it covers the Setup objects too, and its
    # claim - that the Index names every encrypted object the Archive holds -
    # is an HONEST Archive's invariant. A planted machine is precisely a key
    # the Index does not name, so asserting it here would be asserting the
    # attack did not happen. The stronger statement belongs in a hostile test
    # anyway: the Archive holds exactly one key nobody vouches for, it is the
    # one this test planted, and B's push neither adopted it nor rewrote it.
    index = archive.load_index(joined.dest, master)
    named = [(archive.INDEX_LABEL, archive.INDEX_KEY)]
    named += [(archive.session_label(uuid), meta["object"])
              for uuid, meta in index["sessions"].items()]
    named += [(archive.project_label(cwd), meta["object"])
              for cwd, meta in index["projects"].items()]
    named += [(archive.setup_label(machine), archive.setup_key(machine))
              for machine in index.get("setups", {})]
    listed = set(joined.dest.list(archive.SESSIONS_PREFIX)) \
        | set(joined.dest.list(archive.PROJECTS_PREFIX)) \
        | set(joined.dest.list(archive.SETUPS_PREFIX))
    assert listed - {key for _, key in named[1:]} == {ROGUE_OBJECT}, \
        "a push from B adopted the planted machine, or lost track of an object"
    assert joined.dest.read(ROGUE_OBJECT) == b"not a sealed object" * 8, \
        "B's push rewrote the planted object instead of leaving it alone"
    assert ROGUE_MACHINE not in index.get("setups", {}), \
        "a push from B vouched for the machine the attacker invented"

    opened = 0
    for label, key in named:
        try:
            plain = crypto.unseal(joined.dest.read(key), master, label)
        except crypto.CryptoError:
            # Exactly one object may still refuse to open, and it is the one
            # the test corrupted. Any other would mean a push wrote an object
            # this machine's own key cannot read back.
            assert label == archive.session_label(U1), \
                f"pushing from B left {label!r} unopenable"
            continue
        opened += 1
        assert SECRET.encode() not in plain, \
            f"the secret reached sealed object {label!r}"
    assert opened >= 4, "the round trip left almost nothing readable"


# --- stage 7: the machine's own key, and its own longer History ---------------
#
# Three legs about what carryon must never do to ITSELF. The first two are the
# key's side: a handpicked path is the user's word against the one carve-out
# (~/.carryon holds the fallback master key as bare hex no scanner rule sees),
# and 'resolves into' is the spelling that beats a string check. The third is
# the Archive's side of ADR-0002: a machine that fell behind must not shorten
# the only copy of a Session that is not on the machine that is ahead.


def master_key_spellings(master: bytes, recovery: str) -> list:
    """Every byte string whose presence in the Archive would leak the key.

    The raw 32 bytes, both hex cases (the keyring file stores lowercase hex;
    macOS `security` prints uppercase), and the recovery display with and
    without its hyphens. Spelled out here rather than derived from keyring
    internals, so a storage format change cannot quietly shrink the sweep.
    """
    return [master, master.hex().encode("ascii"),
            master.hex().upper().encode("ascii"),
            recovery.encode("ascii"),
            recovery.replace("-", "").encode("ascii")]


def assert_key_nowhere_in_archive(journey) -> None:
    """Every byte of every object, sealed contents included.

    Walking the files alone would pass on an Archive that sealed the key
    inside a Session object - ciphertext shows nothing - so every sealed
    object is opened with this machine's own key and searched too.
    """
    master = keyring.fetch_master(home=journey.home_a)
    spellings = master_key_spellings(master, journey.recovery)
    for path in journey.archive_root.rglob("*"):
        if not path.is_file():
            continue
        key = path.relative_to(journey.archive_root).as_posix()
        blob = path.read_bytes()
        for form in spellings:
            assert form not in key.encode("utf-8"), \
                f"a spelling of the master key names the object {key}"
            assert form not in blob, \
                f"a spelling of the master key is in the bytes of {key}"
    for label, key in sealed_objects(journey.dest, master):
        plain = crypto.unseal(journey.dest.read(key), master, label)
        for form in spellings:
            assert form not in plain, \
                f"a spelling of the master key is sealed inside {label!r}"


def test_a_handpicked_path_resolving_into_carryon_state_is_refused(
        journey, capsys):
    """Two spellings of the same theft, and the sweep that proves neither won.

    The fallback master key is bare hex under ~/.carryon, which no credential
    rule matches and the plaintext Setup half would publish. Handpicking
    '~/.carryon' by name is refused by spelling; what this leg pins is the
    two shapes that beat a spelling check. A handpicked path that IS a link
    resolving into ~/.carryon must die before the capture engine runs at all,
    and an innocent handpicked tree with a link planted one component down
    must refuse the whole Setup - per ADR-0001's posture, not a per-item
    skip - while the encrypted History half is still allowed through.
    """
    home = journey.home_a
    before = carried_bytes(journey.archive_root)

    # (a) the handpicked path is itself a link into carryon's state
    (home / "vault").symlink_to(home / ".carryon")
    cfg = config.load(home)
    cfg = dataclasses.replace(cfg, carry=["~/vault"])
    config.save(cfg, home)
    with pytest.raises(SystemExit) as exc:
        sync.push(ns(apply=True), home)
    assert "carryon's own state" in str(exc.value)
    capsys.readouterr()
    assert carried_bytes(journey.archive_root) == before, \
        "a refused push still moved bytes to the Destination"

    # (b) the handpicked path is innocent; the link is one component inside
    tool = home / ".mytool"
    tool.mkdir()
    (tool / "notes.md").write_text("innocent\n")
    (tool / "cfg.json").symlink_to(home / ".carryon" / "master.key")
    cfg = dataclasses.replace(cfg, carry=["~/.mytool"])
    config.save(cfg, home)
    assert sync.push(ns(apply=True), home) == 2
    out = capsys.readouterr().out
    assert "Setup: not pushed - carryon won't carry these paths:" in out
    assert "reads carryon's own state" in out
    assert ".mytool/cfg.json" in out, "the refusal names the planted link"
    # the refusal is the Setup's, not the push's: the History is encrypted
    # and unchanged, so it reports rather than refuses (ADR-0001)
    assert "History: 0 Sessions pushed (3 unchanged)" in out
    assert carried_bytes(journey.archive_root) == before, \
        "a refused Setup still changed the Archive"
    assert not journey.dest.read("carryon/setups/mac-a/handpicked/"
                                 ".mytool/cfg.json"), \
        "the planted link's target reached the stored Setup"

    assert_key_nowhere_in_archive(journey)


# test_a_tampered_settings_json_is_refused_whole_and_lands_nothing lived here.
#
# Its route was an edit to ONE file inside the plaintext Setup tree -
# claude/settings.json, the file worth an attacker's edit because its hooks are
# shell commands every pulling machine runs - and what it pinned was that the
# refusal is WHOLE: the untampered CLAUDE.md beside it must not land either,
# because a Setup that is half the attacker's choice of files is not a lesser
# version of the pushed one.
#
# ADR-0014 retired the premise and answered the concern in the format. A Setup
# is one sealed object, so there is no file inside one to edit and no honest
# member left to land beside a tampered one; whole is the only granularity the
# object has. Re-pointed at a bit flip in the ciphertext - the only tamper an
# attacker has left - this leg became stage 12's, line for line and weaker:
# that one drives the same route through `cli.main` rather than `sync.pull`, so
# the status it pins is the one a user's shell actually sees, and it asks the
# dry run as well as the apply. Its positive control, its "nothing of the Setup
# moved" sweep and its "the History was never hostage" leg are the same
# assertions this test made.
#
# The item-level half of the old docstring is not lost, but it is a different
# property and it is not whole: a key holder pushing malicious items is
# answered PER ITEM, at exit 0, by the guards in test_sync_security.py and
# test_sync_hostile.py - which is why those suites re-stamp every tamper with
# `reseal_setup` rather than letting the object-level refusal answer for them.


def test_a_push_from_behind_never_shortens_the_archives_session(
        joined, capsys):
    """A machine that fell behind says so instead of overwriting.

    B pulls, then loses the tail of U1's main Transcript - a restored backup,
    an editor crash - leaving a strict byte-prefix of what the Archive holds.
    Its tree hash now differs, so 'unchanged' cannot save it; only ADR-0002's
    union rule, mirrored onto push, stands between this push and the Archive
    keeping the SHORTER copy of a Session whose longer half exists nowhere
    else. The skip must be said by name: a silent one reads as a push that
    carried everything.
    """
    home_b = joined.home_b
    # 2: U3 lands divergent - ADR-0012's exit code.
    assert sync.pull(ns(apply=True), home_b) == 2
    capsys.readouterr()

    app = (home_b / ".claude" / "projects"
           / rekey.encode_project_dir(str(home_b / PROJ_APP)))
    main = app / (U1 + ".jsonl")
    lines = main.read_bytes().splitlines(keepends=True)
    assert len(lines) == 3
    main.write_bytes(b"".join(lines[:-1]))  # a strict prefix: B is behind

    master = keyring.fetch_master(home=home_b)
    entry_before = archive.load_index(joined.dest, master)["sessions"][U1]
    blob_before = joined.dest.read(entry_before["object"])

    assert sync.push(ns(apply=True), home_b) == 0
    out = capsys.readouterr().out

    # said by name: U1 skipped as behind, U3 skipped as divergent, B's own
    # UB pushed, U2 agreed on - and the summary counts all four
    assert "Skipped 2 Sessions rather than overwrite the Archive's copy:" in out
    assert f"  {U1} (claude-code): this machine's copy is behind" in out
    assert "run `carryon pull` first" in out
    assert "History: 1 Session pushed (1 unchanged, 2 skipped)" in out

    # the Archive's longer copy survived, object and Index entry both
    assert joined.dest.read(entry_before["object"]) == blob_before, \
        "a push from behind overwrote the Archive's longer copy"
    index_after = archive.load_index(joined.dest, master)
    assert index_after["sessions"][U1] == entry_before, \
        "the Index entry for the longer copy was rewritten"


# --- stage 8: the same three rules, reached by the other leg -------------------
#
# Every rule below is closed somewhere in this file already, on the leg the
# reviews happened to walk. A guard in one caller is a guard the next caller
# does not have (capture.py says so in as many words), so each of these drives
# the OTHER caller end to end and asks what landed rather than what was
# printed.


def key_bytes_absent(where: str, blob: bytes, spellings) -> None:
    """Fail naming `where` if any spelling of the master key is in `blob`.

    A helper rather than a loop at each site because the failure message is
    the point: a raw assert on `master not in blob` prints the key.
    """
    for form in spellings:
        assert form not in blob, f"a spelling of the master key reached {where}"


PLANTS_IN_A_DECLARED_TREE = (
    # (name, relative path inside a declared tree, how it is made). Three
    # mechanisms, not three spellings of one: a path rule cannot see an alias,
    # identity cannot see a link out of $HOME, and neither reads a directory
    # link the way lands_in_state does.
    ("a symlink to the key", ".claude/commands/notes.md",
     lambda path, home: path.symlink_to(home / ".carryon" / "master.key")),
    ("a hard link to the key", ".claude/agents/notes.md",
     lambda path, home: os.link(home / ".carryon" / "master.key", path)),
    ("a link to the state directory", ".claude/commands/vault",
     lambda path, home: path.symlink_to(home / ".carryon")),
)


@pytest.mark.parametrize("plant", PLANTS_IN_A_DECLARED_TREE)
def test_capture_apply_refuses_a_planted_link_and_writes_no_key(
        journey, capsys, monkeypatch, tmp_path, plant):
    """`carryon capture --apply` is the other door into the state carve-out.

    push refuses a captured path that reads ~/.carryon and there is an e2e leg
    for it; `capture` is a second caller reaching the same engine over the same
    trees, and the plaintext directory it writes is one the README calls safe
    for a private git repo. Every plant here sits one component inside a tree
    an adapter declares - no handpicking involved - so nothing but the engine's
    own rule stands between the fallback master key (bare hex, which no
    credential pattern matches) and a directory the user is about to commit.

    Driven through cli.main, not capture.run: the command resolves its own
    home, reads its own config and swaps its own registry, and every one of
    those is a place the check could be skipped on this leg only.
    """
    name, rel, make = plant
    home = journey.home_a
    master = keyring.fetch_master(home=home)
    spellings = master_key_spellings(master, journey.recovery)

    for declared in (".claude/commands", ".claude/agents"):
        (home / declared).mkdir(parents=True, exist_ok=True)
    (home / ".claude" / "commands" / "review.md").write_text("a command\n")
    planted = home / rel
    make(planted, home)

    out = tmp_path / "captured"
    archive_file = tmp_path / "captured.tar.gz"
    monkeypatch.setenv("HOME", str(home))
    code = cli.main(["capture", "--out", str(out), "--apply",
                     "--archive", str(archive_file)])
    text = capsys.readouterr().out

    assert code == 2, f"{name}: an --apply that refuses exits 2, not 0 or 1"
    assert "Setup: not captured - carryon won't carry these paths:" in text, \
        f"{name} was captured rather than refused"
    assert rel in text, f"{name}: the refusal does not name the planted path"
    key_bytes_absent("the capture report", text.encode("utf-8"), spellings)

    # Nothing was written at all - not the item that would have carried the
    # key, and not the innocent items captured before it either. The refusal
    # runs before the first adapter, so there is no half-written Setup.
    assert carried_bytes(out) == {}, \
        f"{name}: a refused capture still wrote a Setup to disk"
    assert not archive_file.exists(), \
        f"{name}: a refused capture still packed a .tar.gz"

    # And the same command over the same home with the plant gone captures
    # normally, so what refused above was the plant and not the tree.
    planted.unlink()
    assert cli.main(["capture", "--out", str(out), "--apply"]) == 0
    written = carried_bytes(out)
    assert "claude/commands/review.md" in written, \
        f"{name}: the positive control captured nothing to check"
    for rel_out, data in written.items():
        key_bytes_absent(f"the captured Setup at {rel_out}", data, spellings)


def test_a_hard_link_to_the_key_in_a_session_tree_reaches_neither_machine(
        joined, capsys):
    """The state carve-out on the leg that is neither refused nor plaintext.

    Every stage 8 leg above is about a Setup: refused whole, and plaintext at
    the Destination, so a sweep of the Archive's files is the whole check. A
    History is the opposite on both counts - it reports rather than refusing
    (ADR-0001) and it is sealed under the very key at issue - and that is
    exactly why the hard link that started this round survived in it: the
    Archive shows nothing whatever the tar holds. So the sweep here opens
    every sealed object with the master key, and then asks the second question
    a unit suite cannot: what is sitting in the PULLING machine's project
    directory afterwards, at whatever mode a restore left it.

    A hard link, because it is the shape no path rule sees: not a symlink,
    resolve() answers with its own path, comfortably under $HOME and nowhere
    near '.carryon'. It goes on a Session's subtree member rather than on its
    main Transcript, so the Session is still a Session and the rest of it
    still travels - a withheld member must cost the user the member and not
    the work.
    """
    home_a, home_b = joined.home_a, joined.home_b
    master = keyring.fetch_master(home=home_a)
    spellings = master_key_spellings(master, joined.recovery)

    app = home_a / ".claude" / "projects" / rekey.encode_project_dir(
        str(home_a / PROJ_APP))
    planted = app / U1 / "subagents" / "stolen.jsonl"
    os.link(home_a / ".carryon" / "master.key", planted)
    assert planted.stat().st_nlink > 1, "the plant is not a second name"

    assert sync.push(ns(apply=True), home_a) == 0
    push_out = capsys.readouterr().out

    # named where it was met, and the Session carried anyway (ADR-0001)
    assert f"{U1}/subagents/stolen.jsonl" in push_out, \
        "the withheld member was not named in the push report"
    assert "REFUSED" not in push_out, \
        "one link in one project refused a whole History"
    key_bytes_absent("the push report", push_out.encode("utf-8"), spellings)

    # nowhere in the Archive - files, object names, and every seal opened
    assert_key_nowhere_in_archive(joined)

    # ...and nowhere on the machine that pulls it, which is where the bytes
    # actually landed the last time this was open: a 0644 file in a project
    # directory people share and screenshot.
    # 2, not 0: B's own divergent copy of U3 lands in conflicts along the
    # way, and a landed divergence is ADR-0012's exit code. The plant itself
    # contributes nothing to it - the member was withheld at push, so there
    # is no stolen.jsonl in the Archive to land.
    assert sync.pull(ns(apply=True), home_b) == 2
    pull_out = capsys.readouterr().out
    key_bytes_absent("the pull report", pull_out.encode("utf-8"), spellings)
    for rel, data in carried_bytes(home_b).items():
        # ~/.carryon is where this machine's own copy of the key belongs -
        # it was paired with A and holds the same master key by design. The
        # claim is about everywhere a restore writes, which is everywhere
        # else, and excluding the one directory keeps the sweep a claim
        # rather than a tautology.
        if rel.split(os.sep)[0] == ".carryon":
            continue
        key_bytes_absent(f"the pulling machine at ~/{rel}", data, spellings)

    # the positive control: the rest of the Session did travel, so what was
    # withheld is one member rather than the work it belonged to
    app_b = home_b / ".claude" / "projects" / rekey.encode_project_dir(
        str(home_b / PROJ_APP))
    assert (app_b / (U1 + ".jsonl")).is_file()
    assert (app_b / U1 / "subagents" / "sub-1.jsonl").is_file(), \
        "the Session's other subagent journal never arrived"
    assert not (app_b / U1 / "subagents" / "stolen.jsonl").exists()


def test_a_deleted_index_never_downgrades_the_setup_restore(joined, capsys):
    """Deleting one object must not turn a refused Setup into a restored one.

    Three shapes of the same deletion, because they reach the pull through
    three different pieces of code: the Index gone with the Session objects
    still there, the Index gone with everything else swept too, and the Index
    gone on a machine that holds no record of ever having read one here.

    ADR-0014 changed what is at stake without retiring any of the three. The
    old stake was a DOWNGRADE: the Setup half was plaintext and needed no key
    to write (ADR-0004), so the only thing separating "a key holder pushed
    this" from "anyone did" was the encrypted Index, and deleting it used to
    let an attacker's own tree restore unverified behind two notes at exit 0.
    A Setup is one sealed object now, so an attacker cannot author or edit one
    at all and there is no unverified tree left to downgrade to. What a
    deletion can still do is the other harm, and it is the one carryon is
    worse at noticing: DENY the Setup half while the report reads clean. The
    seal proves a key holder wrote these bytes and says nothing about when, so
    with no Index there is nothing that calls the stored Setup current and the
    freshness rule refuses it - correctly, and this pins that it refuses
    LOUDLY, at a non-zero status, with B's own files untouched.

    The assertion that matters is not the sentence but the tree: B's own
    settings must still be B's afterwards, every time.
    """
    home_b = joined.home_b
    before = tree_state(home_b / ".claude")
    assert (home_b / ".claude" / "CLAUDE.md").read_text() == \
        "B's old instructions.\n"

    # Every object as the honest push left it, so the positive control at the
    # end restores the whole Archive rather than only the object this deleted.
    honest = carried_bytes(joined.archive_root)
    joined.dest.delete(archive.INDEX_KEY)

    with pytest.raises(SystemExit) as exc:
        sync.pull(ns(apply=True), home_b)
    first = capsys.readouterr().out
    assert archive.INDEX_KEY in str(exc.value), \
        "the refusal does not name the object that went missing"
    assert "deleted at the Destination" in str(exc.value)
    assert tree_state(home_b / ".claude") == before, \
        "a pull against an Archive with no Index still wrote to the agent tree"
    assert "Setup: restored from machine" not in first

    # Now the shape that has nothing left to contradict itself: every other
    # encrypted object gone, leaving the sealed Setup alone. Before ADR-0014
    # that left a PLAINTEXT Setup half, which was indistinguishable from an
    # Archive pushed without a key; it is distinguishable now - no push
    # produces an Archive with a Setup and no Index - and what still cannot
    # tell them apart is anything ON the Destination. What separates them is
    # this machine's own record of having read an Index here, which arrived
    # inside the pairing wrap before it had ever pulled.
    for prefix in (archive.SESSIONS_PREFIX, archive.PROJECTS_PREFIX):
        for key in joined.dest.list(prefix):
            joined.dest.delete(key)
    assert joined.dest.read(archive.setup_key("mac-a")), \
        "the stored Setup is what this leg is about; it must still be there"

    with pytest.raises(SystemExit) as swept:
        sync.pull(ns(apply=True), home_b)
    second = capsys.readouterr().out
    assert "deleted at the Destination" in str(swept.value), \
        "an emptied Archive read as one that never had an Index"
    assert "refusing to pull" in str(swept.value)
    assert tree_state(home_b / ".claude") == before, \
        "the Setup was restored from an Archive whose Index had been deleted"
    assert "Setup: restored from machine" not in second
    assert not (home_b / ".carryon" / "backups").exists(), \
        "a backup was taken, so a write towards the Setup was attempted"

    # A push is refused for the same reason and leaves the Archive alone: it
    # would re-seal an empty catalogue as the current one.
    archive_before = carried_bytes(joined.archive_root)
    with pytest.raises(SystemExit) as pushed:
        sync.push(ns(apply=True), home_b)
    capsys.readouterr()
    assert "refusing to push" in str(pushed.value)
    assert carried_bytes(joined.archive_root) == archive_before

    # The shape the mark cannot answer: a machine that has never read an Index
    # here at all. One paired by a carryon predating the revision in the
    # pairing payload - a case sync._pairing_payload tolerates by name - or
    # one whose $HOME came back from a backup holds no mark, so the two
    # refusals above have nothing to fire on and the Setup is judged on what
    # the Archive alone can show.
    #
    # The Setup is left exactly as the honest push sealed it. That is the
    # whole of what this arm can still set up, and it is the sharper question
    # anyway: an attacker's edits used to go here, because a plaintext tree
    # took them for free and an unmarked machine used to restore it
    # unverified. Sealing removed the edit, so what is on trial is no longer
    # whether carryon notices the attacker's bytes - it cannot be handed any -
    # but whether an HONEST Setup behind a deleted Index is refused rather
    # than waved through on the one machine that cannot tell the deletion
    # happened. It is never chosen, and the status says so. It used to be
    # chosen and then refused as a replay, which told the user their Index
    # disagreed when it was missing; ADR-0014's amendment dropped that route.
    marks = (home_b / ".carryon" / "state.json").read_text()
    (home_b / ".carryon" / "state.json").unlink()
    assert joined.dest.read(archive.setup_key("mac-a")) == \
        honest[archive.setup_key("mac-a")], \
        "this arm judges the Setup the honest push sealed, unmodified"

    assert sync.pull(ns(apply=True), home_b) == 2
    unmarked = capsys.readouterr().out
    assert "Setup: not restored - " in unmarked, \
        "a sealed Setup with no Index behind it restored on an unmarked machine"
    assert "but no Index, and this machine has never read one there" in unmarked
    # The sentence only this arm reaches: the two refusals above fire on the
    # mark, so the report has to say the mark is absent rather than imply a
    # check it never ran.
    assert "and this machine has never read one there" in unmarked, \
        "the report does not say the one thing that would have settled it"
    assert "freshness stamp" not in unmarked, \
        "the Setup was chosen and refused as a replay, not left unchosen"
    assert "ADR-0004" not in unmarked, \
        "the notes still cite the keyless push ADR-0014 removed"
    assert tree_state(home_b / ".claude") == before, \
        "a Setup nothing calls current landed on a machine with no mark"

    # The arm that used to follow asserted the opposite verdict on a
    # DELIBERATELY keyless Archive - ADR-0004's, which carried no tag at all -
    # and it is gone rather than re-pointed, the same way its twins in
    # test_index_trust.py and test_index_replay.py went. It was the control
    # proving the refusal above was "this tag has no Index entry" and not the
    # blunter "no Index means no Setup"; ADR-0014 made the blunter rule the
    # correct one, since no push writes an Archive with a Setup and no Index,
    # so the premise it needed - an Archive a keyless push produced - is one
    # nothing can create any more. Rebuilding it by hand would assert that
    # carryon honours a format it no longer has.
    #
    # Which leaves the refusal above with no positive control on this machine,
    # and that is what the final arm supplies: the mark restored and the
    # Archive whole, the same pull lands the same Setup. A refusal that fires
    # on every input is not a check, and that is the arm that rules it out.
    (home_b / ".carryon" / "state.json").write_text(marks)

    # Positive control: put the Archive back as it was and the same pull
    # restores the same Setup, authenticated - so what refused above was the
    # deletion and not some other check that would have refused anyway. 2,
    # not 0: with the whole Archive back, the History lands too and U3 is
    # divergent - ADR-0012's exit code; the Setup's own verdict is asserted
    # on the report lines below.
    for key, data in honest.items():
        joined.dest.write(key, data)
    assert sync.pull(ns(apply=True), home_b) == 2
    out = capsys.readouterr().out
    assert "Setup: restored from machine 'mac-a'" in out
    assert "nothing in the encrypted Index vouches" not in out, \
        "the restored Setup was the downgraded one even with the Index intact"
    assert (home_b / ".claude" / "CLAUDE.md").read_text() == "Answer briefly.\n"


def test_a_restored_session_is_never_written_through_a_planted_link(
        joined, capsys):
    """ADR-0007's deference on the History leg, where the link is anybody's.

    The Setup leg's version of this is a dotfiles-owned settings.json and it
    has its own leg above. This is the other one: a link inside an agent's
    PROJECT tree, which needs no master key and no Destination access to
    plant - a previous pull's, a stow run, or an attacker with an account on
    the machine. Four shapes at once, because they reach different writers and
    different rules: a leaf link where a Session member lands
    (unpack_session), a linked DIRECTORY one component above one (the case
    that keeps recurring), a leaf link where the project residue lands
    (_extract_tree), and a HARD link, which is a second name for the same file
    and answers every question a path rule can put - st_nlink is the only
    tell, and fs.held_by is the only place that asks it.

    --force is asserted rather than assumed, and against a repo of its own:
    B's dotfiles already own settings.json, so a --force pull writes through
    THAT link by design (ADR-0007) and a single shared directory could not
    tell the two legs apart. The project tree's links point at 'projrepo'
    instead, which nothing declares and nothing may write to at all.
    """
    home_b = joined.home_b
    cwd_app_b = str(home_b / PROJ_APP)
    slug = rekey.encode_project_dir(cwd_app_b)
    app = home_b / ".claude" / "projects" / slug

    repo = home_b / "projrepo"
    repo.mkdir()
    (repo / "journal.jsonl").write_text("the project repo's own journal\n")
    (repo / "subagents").mkdir()
    (repo / "subagents" / "sub-1.jsonl").write_text("the repo's own subagent\n")
    (repo / "MEMORY.md").write_text("the repo's own memory\n")
    (repo / "u3.jsonl").write_text(jline({"cwd": str(home_b / PROJ_WEB),
                                          "type": "meta"}))
    repo_before = tree_state(repo)

    (app / U1 / "workflows" / "run-1").mkdir(parents=True)
    (app / U1 / "workflows" / "run-1" / "journal.jsonl").symlink_to(
        repo / "journal.jsonl")
    (app / U1 / "subagents").symlink_to(repo / "subagents")
    (app / "memory").mkdir()
    (app / "memory" / "MEMORY.md").symlink_to(repo / "MEMORY.md")

    # The hard link goes on U3's main Transcript, and its content is a strict
    # byte-prefix of the Archive's copy - so ADR-0002 says the incoming tree
    # replaces this one, and every write and every sweep of that replacement
    # is aimed at a second name for a file in the repo.
    web = home_b / ".claude" / "projects" / rekey.encode_project_dir(
        str(home_b / PROJ_WEB))
    (web / (U3 + ".jsonl")).unlink()
    os.link(repo / "u3.jsonl", web / (U3 + ".jsonl"))

    assert sync.pull(ns(apply=True, verbose=True), home_b) == 0
    out = capsys.readouterr().out

    # -- the links still stand and the repo behind them is untouched ---------
    assert (app / U1 / "subagents").is_symlink()
    assert (app / U1 / "workflows" / "run-1" / "journal.jsonl").is_symlink()
    assert (app / "memory" / "MEMORY.md").is_symlink()
    assert (web / (U3 + ".jsonl")).stat().st_nlink > 1, \
        "the hard link was broken by the restore rather than deferred to"
    assert tree_state(repo) == repo_before, \
        "a restored Session was written through a link into a repo it owns"
    for rel, data in carried_bytes(repo).items():
        assert cwd_app_b.encode() not in data, \
            f"a Session's contents reached the project repo at {rel}"

    # -- each one named, and counted as deference rather than as a failure ---
    assert ("  not written: 4 files - a link already holds each path (a "
            "History is never written through one, --force included):") in out
    for rel in (f".claude/projects/{slug}/{U1}/subagents/sub-1.jsonl",
                f".claude/projects/{slug}/{U1}/workflows/run-1/journal.jsonl",
                f".claude/projects/{slug}/memory/MEMORY.md",
                f"/{U3}.jsonl"):
        assert rel in out, f"the deferred member {rel} went unnamed"
    assert "hard link" in out, "the hard link was reported as a symlink"

    # -- and the rest of the Session landed: deference is not a failed pull --
    main = app / (U1 + ".jsonl")
    assert json.loads(main.read_text().splitlines()[0])["cwd"] == cwd_app_b
    assert (app / (U2 + ".jsonl")).is_file()
    assert "History: 3 Sessions pulled (0 unchanged)" in out
    assert "replace" in out, \
        "U3 was not on the replacement path, so the sweep was never asked"

    # -- --force does not reach this leg -------------------------------------
    #    The control is the Setup leg in the same run: --force is exactly the
    #    flag that writes through B's dotfiles-owned settings.json, so seeing
    #    that happen while the project repo stays untouched is what makes the
    #    claim about this leg rather than about a flag that never arrived.
    assert sync.pull(ns(apply=True, force=True), home_b) == 0
    forced = capsys.readouterr().out
    assert (home_b / "dotfiles" / "settings.json").read_text() == \
        '{"model": "opus"}', \
        "--force never reached the Setup leg, so this proves nothing"
    assert tree_state(repo) == repo_before, \
        "--force wrote a restored Session through a link it does not own"
    assert (app / U1 / "subagents").is_symlink()
    assert (app / U1 / "workflows" / "run-1" / "journal.jsonl").is_symlink()
    assert "--force included" in forced

    # -- and a third pull is still deference, not a slow write-through -------
    assert sync.pull(ns(apply=True), home_b) == 0
    capsys.readouterr()
    assert tree_state(repo) == repo_before


# --- stage 9: the honest divergence, driven the way a user reaches it ---------


def test_a_behind_machine_pulls_and_keeps_every_journal_only_it_had(
        joined, capsys):
    """Two machines resume one Session; neither loses the journal only it has.

    Nothing in this leg is an attack. It is the shape ADR-0002 was written
    about and the shape push's skip message promises a cure for: A and B both
    hold U1, each has grown a subagent journal the other has never seen, and
    A's main Transcript is a strict byte-prefix of B's. B pushes. A pushes and
    is told it is behind, with 'pull first' as the cure. A pulls.

    'Pull first' is only a cure if the pull that follows it is a union. A
    Session is stored as one tarred tree (ADR-0003) and replaced whole, so the
    replacement branch is exactly where "pull never deletes" is easiest to
    lose - and a machine reaches it by doing what the previous command told it
    to do. So the assertions are about the tree A ends with, member by member,
    and about the report saying what it did to it: a keep the user cannot see
    is indistinguishable from a deletion until they go looking for the file.

    The last leg turns the same round trip on the machine that is NOT behind
    on its main Transcript, because that is the branch the rule never reached.
    B ends level with the Archive on the main and behind it on the tree, and a
    pull that leaves it there hands the user a push refused for ever with
    'pull first' as its only advice.
    """
    home_a, home_b = joined.home_a, joined.home_b
    app_a = (home_a / ".claude" / "projects"
             / rekey.encode_project_dir(str(home_a / PROJ_APP)))
    app_b = (home_b / ".claude" / "projects"
             / rekey.encode_project_dir(str(home_b / PROJ_APP)))

    # B catches up, so the two machines start from the same U1 tree and every
    # difference below is one they grew apart on afterwards. 2: B's own U3
    # lands divergent along the way - ADR-0012's exit code.
    assert sync.pull(ns(apply=True), home_b) == 2
    capsys.readouterr()
    assert tree_state(app_a / U1).keys() == tree_state(app_b / U1).keys()

    # Each machine grows a subagent journal the other has never seen, and B
    # takes the conversation one turn further.
    (app_a / U1 / "subagents" / "only-on-a.jsonl").write_text(
        jline({"step": "a", "file_path": str(home_a / PROJ_APP) + "/a.py"}))
    (app_b / U1 / "subagents" / "only-on-b.jsonl").write_text(
        jline({"step": "b", "file_path": str(home_b / PROJ_APP) + "/b.py"}))
    main_b = app_b / (U1 + ".jsonl")
    main_b.write_text(main_b.read_text()
                      + jline({"type": "user", "text": "one more turn on b"}))
    main_a = app_a / (U1 + ".jsonl")
    a_only_before = (app_a / U1 / "subagents" / "only-on-a.jsonl").read_text()
    assert len(main_a.read_bytes()) < len(main_b.read_bytes())

    # B pushes first, so the Archive holds the longer main and B's journal.
    assert sync.push(ns(apply=True), home_b) == 0
    assert f"  {U1} (claude-code): " not in capsys.readouterr().out, \
        "B was not ahead of the Archive, so this leg never reaches the union"

    # A pushes and is refused, by name, with the cure named too.
    assert sync.push(ns(apply=True), home_a) == 0
    push_a = capsys.readouterr().out
    assert f"  {U1} (claude-code): " in push_a
    assert "run `carryon pull` first" in push_a, \
        "the skip did not tell the user what to do about it"

    # A does what it was told.
    assert sync.pull(ns(apply=True, verbose=True), home_a) == 0
    pull_a = capsys.readouterr().out

    # -- both journals survive, and A ends on the longer main ---------------
    subagents = sorted(p.name for p in (app_a / U1 / "subagents").iterdir())
    assert subagents == ["only-on-a.jsonl", "only-on-b.jsonl",
                         "sub-1.jsonl"], \
        "the replacement did not union the subtree: a journal was deleted"
    assert (app_a / U1 / "subagents" / "only-on-a.jsonl").read_text() == \
        a_only_before, "A's own journal was overwritten by the replacement"
    assert (app_a / U1 / "workflows" / "run-1" / "journal.jsonl").is_file()
    assert "one more turn on b" in main_a.read_text(), \
        "A did not end up with the longer main Transcript"
    assert len(main_a.read_bytes().splitlines()) == 4

    # B's journal landed re-keyed against A's home, not B's (ADR-0006).
    landed = (app_a / U1 / "subagents" / "only-on-b.jsonl").read_text()
    assert str(home_a / PROJ_APP) + "/b.py" in landed
    assert str(home_b) not in landed

    # -- and the report said what it did to the tree ------------------------
    assert f"replace  {U1}" in pull_a
    assert f"keep     {U1} (claude-code) - 1 file(s) only this machine has" \
        in pull_a, \
        "the kept local journal was never named, so a user cannot tell a " \
        "union from a deletion"

    # -- and the cure actually worked: A's push now goes through ------------
    assert sync.push(ns(apply=True), home_a) == 0
    push_again = capsys.readouterr().out
    assert U1 not in push_again, \
        "'pull first' did not make the push that follows it possible"
    master = keyring.fetch_master(home=home_a)
    stored = _stored_session_members(joined.dest, master, U1)
    assert f"{U1}/subagents/only-on-a.jsonl" in stored
    assert f"{U1}/subagents/only-on-b.jsonl" in stored

    # -- now the same round trip from the side whose main did NOT move ------
    #    B's main Transcript is already the Archive's, so no replacement is
    #    authorised and the whole question is about the tree beneath it: A's
    #    journal, which B has never seen, and the memory file B is now a
    #    strict byte-prefix of. Its push is refused with the same one-line
    #    cure, and the pull that follows has to make that cure real.
    memory_a = app_a / "memory" / "MEMORY.md"
    memory_a.write_text(memory_a.read_text() + "and a line only A wrote.\n")
    assert sync.push(ns(apply=True), home_a) == 0
    capsys.readouterr()

    assert sync.push(ns(apply=True), home_b) == 0
    push_b = capsys.readouterr().out
    assert "`carryon pull` first" in push_b, \
        "B was not behind on anything, so this leg tests nothing"

    # Still 2: U3 is still divergent, and every pull that meets it says so
    # (ADR-0012) - the union this leg is about is asserted on the tree below.
    assert sync.pull(ns(apply=True, verbose=True), home_b) == 2
    pull_b = capsys.readouterr().out
    assert (app_b / U1 / "subagents" / "only-on-a.jsonl").is_file(), \
        "a member the Archive held and this machine did not never landed"
    assert (app_b / U1 / "subagents" / "only-on-b.jsonl").is_file(), \
        "the union wrote over the journal only this machine had"
    assert "and a line only A wrote." in \
        (app_b / "memory" / "MEMORY.md").read_text(), \
        "a memory file this machine was behind on was never caught up, so " \
        "the 'pull first' it was just told to run cured nothing"
    assert "union" in pull_b

    assert sync.push(ns(apply=True), home_b) == 0
    push_b_again = capsys.readouterr().out
    assert "`carryon pull` first" not in push_b_again, \
        "pulling first did not make the push it named possible:\n" \
        + push_b_again


def _stored_session_members(dest, master, uuid) -> dict:
    """{member name: bytes} of the Archive's copy of one Session tree."""
    index = archive.load_index(dest, master)
    tar_bytes = archive.get_session(dest, master, uuid,
                                    index["sessions"][uuid]["object"])
    with tarfile.open(fileobj=io.BytesIO(tar_bytes)) as tar:
        return {m.name: tar.extractfile(m).read()
                for m in tar.getmembers() if m.isfile()}


# --- stage 10: an Archive that has been damaged -------------------------------
#
# Not an attack, and deliberately not: both damages below need the master key
# to compose, because the Index is sealed and so is every object. What they
# model is a key holder's Archive with something wrong in it - a lost block, a
# conflict copy from a synced folder, a carryon whose own bug wrote a name no
# carryon can read back - and the promise ADR-0009 makes about a Destination's
# objects, held to at the same granularity for the Index's own entries: the
# damaged record is refused BY NAME and everything undamaged still moves.
#
# The two are together in one Archive on purpose. A leg that reports the first
# and aborts on the second reads to the user as a leg that reported.


def reseal_index(dest, master, edit) -> None:
    """Re-seal the Archive's Index with `edit` applied to it.

    Sealed here rather than through archive.save_index, which asks the
    reader's own question of every live catalogue key and so cannot write the
    damage this stage is about. That is the fix working, and it would leave
    the reader's half untestable through the writer: these bytes arrive from
    another carryon, or from a Destination that gave a damaged copy back.
    """
    raw = crypto.unseal(dest.read(archive.INDEX_KEY), master,
                        archive.INDEX_LABEL)
    index = json.loads(raw.decode("utf-8"))
    edit(index)
    index["revision"] = int(index.get("revision", 0)) + 1
    dest.write(archive.INDEX_KEY, crypto.seal(
        json.dumps(index, sort_keys=True).encode("utf-8"), master,
        archive.INDEX_LABEL))


def damage_archive(joined) -> str:
    """Damage one Session's object and one Session's catalogue key.

    U1's stored plaintext stops being a tar while staying sealed under U1's
    own label, so it authenticates and fails at exactly one place: the open.
    U2's entry is moved to a key holding a lone surrogate - legal JSON, six
    ASCII characters where the Destination can see it, and neither a name nor
    a label this machine can encode. Returns the damaged key.
    """
    master = keyring.fetch_master(home=joined.home_b)
    dest = joined.dest
    victim = archive.load_index(dest, master)["sessions"][U1]["object"]
    dest.write(victim, crypto.seal(b"a lost block, not a tar", master,
                                   archive.session_label(U1)))
    bad_key = U2 + LONE_SURROGATE
    reseal_index(dest, master, lambda index: index["sessions"].update(
        {bad_key: index["sessions"].pop(U2)}))
    return bad_key


def test_a_damaged_archive_lands_everything_undamaged_and_names_the_rest(
        joined, capsys):
    """One pull, two damaged records, and the rest of the Archive still lands.

    Each damage has its own unit suite; what only this leg can ask is what the
    pull as a whole did with both at once - and the two answers used to differ
    in kind. A stored object that is not a tar was already one line of a
    report and a skipped Session. A catalogue key this machine cannot use took
    the whole Index with it: no Sessions, no residue, no Setup, on every
    machine that ever pulls, over one record out of five. The remedy has to be
    the size of the damage, or a byte in the wrong place is a Destination
    nobody can pull from again.

    So the assertions are about what LANDED as much as about what was named.
    A refusal that reports honestly and restores nothing is the failure this
    rules out, and it is the one that reads like success.
    """
    home_b = joined.home_b
    bad_key = damage_archive(joined)
    cwd_app_b = str(home_b / PROJ_APP)
    cwd_web_b = str(home_b / PROJ_WEB)

    # 2, not a raise: the shortfall is flagged in the code once everything
    # else has landed (ADR-0012) - the raise starved sync's push half.
    assert sync.pull(ns(apply=True), home_b) == 2
    out = capsys.readouterr().out

    # -- it finished: the report reached its summary -------------------------
    assert ("History: 0 Sessions pulled (0 unchanged), "
            "1 project memory pulled (0 unchanged)") in out, \
        "the pull stopped before it printed its summary"
    assert "  diverged: 1 Session - " in out
    assert "): 3 files written" in out and "  skipped: " in out

    # -- both damaged records named, neither silently dropped ----------------
    assert U1 in out and "not a tar" in out, \
        "the damaged Session object was dropped without a word"
    assert U2 in out and "sessions" in out, \
        "the Index entry this machine could not use went unmentioned"
    closing = out.split("still has them:")[1]
    assert U1 in closing and U2 in closing, \
        "the closing sentence does not say what was left behind"
    # The key is a string this machine cannot encode, and the report line is
    # the whole of what the user gets: printing it raw is UnicodeEncodeError
    # out of the report about it.
    assert LONE_SURROGATE not in out, \
        "an unencodable catalogue key reached the terminal unescaped"
    assert r"\udcff" in out, "the escaped key is not the one shown"

    # -- everything undamaged landed -----------------------------------------
    web = home_b / ".claude" / "projects" / rekey.encode_project_dir(cwd_web_b)
    assert (web / (U3 + ".jsonl")).read_text().endswith(
        "a different second line\"}\n"), "the local divergent copy was replaced"
    assert (home_b / ".carryon" / "conflicts" / U3 / (U3 + ".jsonl")).is_file()
    app = home_b / ".claude" / "projects" / rekey.encode_project_dir(cwd_app_b)
    assert f"{cwd_app_b}/docs" in (app / "memory" / "MEMORY.md").read_text(), \
        "the project residue never landed"
    assert (home_b / ".claude" / "CLAUDE.md").read_text() == "Answer briefly.\n"
    assert (home_b / ".claude" / "skills" / "mine" / "SKILL.md").read_text() \
        == "authored here\n"
    assert (home_b / ".claude" / "settings.json").is_symlink(), \
        "the dotfiles link stopped being deferred to once damage was in play"

    # ... and only the two damaged Sessions did not
    assert list((home_b / ".claude").rglob(U1 + ".jsonl")) == []
    assert list((home_b / ".claude").rglob(U2 + ".jsonl")) == []
    own = (home_b / ".claude" / "projects"
           / rekey.encode_project_dir(str(home_b / "work/notes")))
    assert (own / (UB + ".jsonl")).is_file(), "B's own Session was deleted"

    # -- a second pull says the same, and moves nothing ----------------------
    claude_before = tree_state(home_b / ".claude")
    assert sync.pull(ns(apply=True), home_b) == 2, \
        "the second pull stopped flagging the same damage (ADR-0012's code)"
    second = capsys.readouterr().out
    assert tree_state(home_b / ".claude") == claude_before, \
        "a second pull against the same damaged Archive moved the agent tree"
    assert U1 in second and U2 in second, \
        "the second pull stopped naming what the first one named"


def test_a_push_over_a_damaged_archive_carries_the_rest_and_keeps_the_damage(
        joined, capsys):
    """The other leg, and the question a pull cannot ask: what does a push
    WRITE over a damaged catalogue?

    A push seals the Index again, so an entry it declined to read is an entry
    it is about to decide the fate of. Dropping it would be a repair carryon
    is not entitled to make: the entry is the only record of which object
    holds that Session, its key is the only name that object was sealed under,
    and this machine could not read either. So the damaged record is carried
    through untouched and named again, while everything this push does know
    about goes up as usual - and the machine that still holds the Session
    heals the catalogue on its next push, which is the cure the report names.
    """
    home_a, home_b = joined.home_a, joined.home_b
    bad_key = damage_archive(joined)
    master = keyring.fetch_master(home=home_b)

    # B pulls first, so it holds what the Archive could still give it, then
    # pushes its own Session on top of the damaged catalogue. The 2 is the
    # damage flagged (ADR-0012's code, not a raise) - which is exactly what
    # lets the push below happen at all under sync.
    assert sync.pull(ns(apply=True), home_b) == 2
    capsys.readouterr()

    assert sync.push(ns(apply=True), home_b) == 0
    push_out = capsys.readouterr().out
    assert U2 in push_out and r"\udcff" in push_out, \
        "the push never said which record it could not read"
    assert LONE_SURROGATE not in push_out

    # -- the damage is still there, and the Index still opens ----------------
    raw = crypto.unseal(joined.dest.read(archive.INDEX_KEY), master,
                        archive.INDEX_LABEL)
    stored = json.loads(raw.decode("utf-8"))
    assert bad_key in stored["sessions"], \
        "the push deleted a key holder's record it could not read"
    assert stored["sessions"][bad_key]["object"] in \
        joined.dest.list(archive.SESSIONS_PREFIX), \
        "the object that record points at went with it"
    index = archive.load_index(joined.dest, master)
    assert UB in index["sessions"], "B's own Session never reached the Archive"
    assert U2 not in index["sessions"] and bad_key not in index["sessions"], \
        "a key no machine can use came back into the live catalogue"

    # -- and A, which still holds U2, heals the catalogue on its next push ---
    assert sync.push(ns(apply=True), home_a) == 0
    capsys.readouterr()
    healed = archive.load_index(joined.dest, master)
    assert U2 in healed["sessions"], \
        "the machine that still held the Session could not re-mint its key"
    # Still flagged: a damaged OBJECT is not something a push can heal -
    # push refuses to overwrite an Archive copy it could not read - and the
    # unreadable record is still there to be named, since re-minting the key
    # is not the same as repairing the entry that carried the old one. A
    # code rather than a raise, like every shortfall a finished pull reports
    # (ADR-0012).
    capsys.readouterr()
    assert sync.pull(ns(apply=True), home_b) == 2
    closing = capsys.readouterr().out.split("still has them:")[1]
    assert U1 in closing and U2 + r"\udcff" in closing, \
        "the closing sentence stopped naming the record no push could repair"
    assert list((home_b / ".claude").rglob(U2 + ".jsonl")), \
        "the healed entry did not restore the Session it names"


# --- stage 11: carryon's own state file, damaged -----------------------------
#
# Every stage above damages something at the Destination. This one damages the
# one file on THIS side of the boundary that both commands read before they
# decide anything: ~/.carryon/state.json, the Archive's high-water mark.
#
# It is here rather than only in a unit suite because the promise is about the
# command rather than about the read. The mark exists to make carryon notice
# MORE - a deleted Index, a rolled-back one - and a check that can stop a
# machine working is worse than the check being absent, so a mark that will not
# read has to cost one warning and nothing else. What a unit test cannot ask is
# whether the Snapshot still moved: a push that warns and carries nothing, or a
# pull that warns and lands nothing, reads like success in a report.


def _damage_binary(path) -> None:
    """A truncated write, or a synced folder's conflict copy: not UTF-8 at
    all, which is the shape that used to be a bare UnicodeDecodeError."""
    path.write_bytes(b'{"destinations": \xff\xfe}')


def _damage_truncated(path) -> None:
    path.write_text('{"destinations": {"')


def _damage_wrong_shape(path) -> None:
    """Valid JSON, and not the object every file carryon keeps for itself is."""
    path.write_text("[1, 2, 3]")


def _damage_named_pipe(path) -> None:
    """The one that hangs rather than raises: open() on a fifo waits for a
    writer. One `mkfifo` from any process running as the user, no key and no
    Destination access involved."""
    path.unlink()
    os.mkfifo(str(path))


def _damage_directory(path) -> None:
    path.unlink()
    path.mkdir()


DAMAGED_STATE_FILES = [
    ("not UTF-8 at all", _damage_binary),
    ("truncated mid-write", _damage_truncated),
    ("a JSON array, not an object", _damage_wrong_shape),
    ("a named pipe", _damage_named_pipe),
    ("a directory", _damage_directory),
]


@pytest.mark.parametrize("damage", DAMAGED_STATE_FILES)
def test_a_damaged_state_file_stops_neither_a_push_nor_a_pull(
        joined, capsys, damage):
    """Both commands a user actually runs, over a mark that will not read.

    The assertions are about what MOVED. A warning is required and is the
    cheap half: what this leg exists for is that A's new Transcript reached
    the Archive and B's pull laid the whole History down anyway, because the
    high-water mark is deliberately never a gate (`sync._load_state`) and a
    guard that stops a machine working is the guard's own defect.

    Each command runs under a time limit, because one of these shapes fails by
    not returning rather than by raising: a named pipe at the name blocks the
    open until a writer comes, and a run that never comes back prints no
    report for any other assertion here to read. Measured against the read
    this file had before `fs.read_state_json`: the fifo hung, the array
    was an AttributeError and the non-UTF-8 bytes a UnicodeDecodeError, while
    the truncated file and the directory were already answered - which is why
    all five are here and only three of them are the regression.
    """
    name, make = damage
    home_a, home_b = joined.home_a, joined.home_b
    app_a = home_a / ".claude" / "projects" / rekey.encode_project_dir(
        str(home_a / PROJ_APP))
    main = app_a / (U1 + ".jsonl")
    # An append, so ADR-0002's union rule authorises the upload and this push
    # has something real to carry rather than reporting 'unchanged' about
    # everything and passing for the wrong reason.
    main.write_text(main.read_text()
                    + jline({"type": "user", "text": "one more turn"}))

    # -- the push leg --------------------------------------------------------
    make(home_a / ".carryon" / "state.json")
    with time_limit(JOURNEY_LIMIT):
        assert sync.push(ns(apply=True), home_a) == 0, \
            f"a state.json that is {name} refused a push"
    push_out = capsys.readouterr().out
    assert "History: " in push_out, \
        f"the push stopped before its summary over a state.json that is {name}"
    assert "state.json" in push_out and "warning" in push_out, \
        "the mark could not be read and the push said nothing about it"
    assert "History: 1 Session pushed" in push_out, \
        "the push warned about the mark and carried no Session"

    master = keyring.fetch_master(home=home_a)
    stored = _stored_session_members(joined.dest, master, U1)
    assert b"one more turn" in stored[U1 + ".jsonl"], \
        "the appended turn never reached the Archive"

    # -- the pull leg, on the other machine ----------------------------------
    # 2 is U3's divergence landing (ADR-0012's exit code), not a refusal:
    # the mark's own verdict is the "refusing to pull" absence below, and
    # the summary line proves the pull ran to the end.
    make(home_b / ".carryon" / "state.json")
    with time_limit(JOURNEY_LIMIT):
        assert sync.pull(ns(apply=True), home_b) == 2, \
            f"a state.json that is {name} refused a pull"
    pull_out = capsys.readouterr().out
    assert "History: " in pull_out, \
        f"the pull stopped before its summary over a state.json that is {name}"
    assert "state.json" in pull_out and "warning" in pull_out
    assert "refusing to pull" not in pull_out, \
        "a mark this machine could not read became a gate"

    app_b = home_b / ".claude" / "projects" / rekey.encode_project_dir(
        str(home_b / PROJ_APP))
    assert "one more turn" in (app_b / (U1 + ".jsonl")).read_text(), \
        "the History did not land while the mark was unreadable"
    assert (app_b / U1 / "workflows" / "run-1" / "journal.jsonl").is_file()
    assert (home_b / ".claude" / "CLAUDE.md").read_text() == \
        "Answer briefly.\n", "the Setup half did not land either"
    own = (home_b / ".claude" / "projects"
           / rekey.encode_project_dir(str(home_b / "work/notes")))
    assert (own / (UB + ".jsonl")).is_file(), "B's own Session was deleted"


def test_the_state_file_is_still_the_check_it_is_there_to_be(joined, capsys):
    """The control for the five legs above: undamaged, the mark still bites.

    Five tests that pass whatever the file holds would pass equally against a
    carryon that never read it, and the whole cost of the tolerance above is
    that this machine notices one rollback less. So the same Archive is rolled
    back under a mark that IS readable, and the Setup half has to refuse.
    """
    home_b = joined.home_b
    state = home_b / ".carryon" / "state.json"
    # 2: U3 lands divergent - ADR-0012's exit code.
    assert sync.pull(ns(apply=True), home_b) == 2
    capsys.readouterr()
    assert sync._seen_revision(home_b, joined.dest_spec) > 0, \
        "an honest pull recorded no high-water mark at all"

    # A mark this machine can read, saying it has already seen further than
    # the Archive now serves. Written rather than manufactured at the
    # Destination, because what is being checked is the READ of this file:
    # the Archive is untouched and the refusal has to come from here.
    state.write_text(json.dumps(
        {"destinations": {joined.dest_spec: {"index_revision": 99}}}))
    assert sync.pull(ns(apply=True), home_b) == 2, \
        "a readable mark ahead of the Archive did not refuse the Setup"
    out = capsys.readouterr().out
    assert "rolled back" in out
    assert "Setup: not restored - the Archive's Index has been rolled back" \
        in out

    # ... and with the same claim in a file this machine cannot read, the very
    # same Archive restores. That is the cost of the rule stated as a test
    # rather than as a sentence: one rollback less noticed, nothing else.
    _damage_binary(state)
    with time_limit(JOURNEY_LIMIT):
        # Still 2, and still not the mark's doing: U3 is still divergent
        # (ADR-0012); what this arm pins is the two report lines below.
        assert sync.pull(ns(apply=True), home_b) == 2
    unmarked = capsys.readouterr().out
    assert "rolled back" not in unmarked
    assert "Setup: restored from machine 'mac-a'" in unmarked


# --- stage 12: what the shell sees when a Setup is refused -------------------
#
# ADR-0002 makes a Setup a replacement: it lands whole or not at all. So a
# stored Setup carryon was offered and would not use is a pull that did less
# than it was asked, and the only place a script can learn that is the exit
# status. Every check that catches one used to print its refusal and return 0.
#
# The route here used to be a REMOVAL - the key holder's tag stripped while the
# encrypted Index still recorded the tree as authenticated - chosen because it
# was the cheapest sentence an attacker with write access could write and a
# different one from the tampered-content route stage 8 drives. ADR-0014 took
# that choice away rather than answering it: there is no tag to strip, and
# nothing inside a sealed object an attacker can reach one member of. Tampering
# is what is left, so the two stages share a route now and the thing that makes
# this one worth keeping is the one the comment above already gives - it is
# driven through cli.main, because the status a user's shell sees is the one the
# `carryon` entry point returns, not the one sync.pull happens to hand back to a
# test - plus the dry run, which is the call a script makes to decide whether to
# make the other one.


def test_a_pull_whose_setup_is_refused_exits_non_zero_through_the_cli(
        joined, capsys, monkeypatch):
    home_b = joined.home_b
    monkeypatch.setenv("HOME", str(home_b))
    setup_key = archive.setup_key("mac-a")
    honest = joined.dest.read(setup_key)
    assert honest, "the sealed object this leg damages"
    joined.dest.write(setup_key, honest[:-1] + bytes([honest[-1] ^ 0xFF]))

    # The dry run first: a plan that would refuse says so in its status too,
    # so `carryon pull` in a script is answerable before anything is written.
    assert cli.main(["pull"]) == 1
    planned = capsys.readouterr().out
    assert "failed its integrity check" in planned
    assert tree_state(home_b / ".claude") != {}, "the fixture built no tree"

    before = tree_state(home_b / ".claude")
    assert cli.main(["pull", "--apply"]) == 2, \
        "a refused Setup came back as a successful pull"
    out = capsys.readouterr().out
    assert "failed its integrity check" in out
    assert ("The key is right, so it was changed or damaged at the "
            "Destination; nothing was restored from it.") in out
    # The refusal is whole, and the summary is where a script reads that: the
    # seal's own sentence says why one object was refused, these two say that
    # nothing out of it was used. The freshness door spells its refusal
    # 'refused whole' instead, which is why the phrase this used to pin is not
    # the one a damaged seal produces.
    assert "Setup: not restored - " in out, \
        "the status changed and the report never explained why"

    # Nothing of the Setup moved: the plain file was not replaced, the
    # dotfiles link was not written through, and no backup was taken - a
    # backup would mean a write had been attempted.
    assert (home_b / ".claude" / "CLAUDE.md").read_text() == \
        "B's old instructions.\n"
    assert (home_b / ".claude" / "settings.json").is_symlink()
    assert (home_b / "dotfiles" / "settings.json").read_text() == \
        '{"model": "dotfiles"}'
    assert not (home_b / ".claude" / "skills").exists(), \
        "part of a refused Setup landed anyway"
    assert not (home_b / ".carryon" / "backups").exists()

    # ... while the History did land, which is the half that must not be
    # hostage to the Setup's refusal (ADR-0002: a History accumulates).
    assert "History: 2 Sessions pulled" in out
    app_b = home_b / ".claude" / "projects" / rekey.encode_project_dir(
        str(home_b / PROJ_APP))
    assert (app_b / (U1 + ".jsonl")).is_file()
    assert tree_state(home_b / ".claude") != before, \
        "the pull exited non-zero and laid no History down either"

    # Positive control: put the honest bytes back and the same Setup restores,
    # so what refused above was the damaged seal and not some other check. The
    # status stays 2 for a different reason - U3 is still divergent
    # (ADR-0012) - so the Setup's own verdict is read off the report lines.
    joined.dest.write(setup_key, honest)
    assert cli.main(["pull", "--apply"]) == 2
    healed = capsys.readouterr().out
    assert "failed its integrity check" not in healed
    assert "none of it landed" not in healed
    assert (home_b / ".claude" / "CLAUDE.md").read_text() == "Answer briefly.\n"


# --- stage 13: the same journey, over git ------------------------------------
#
# Every stage above runs against a directory Destination, which is one syscall
# away from carryon's own process: a write is a write, a listing is a listing,
# and a read gives back what the last write put there. A git Destination
# agrees to none of that. Its write is a syscall into a CACHE and the
# Archive-facing half is add/commit/push; its listing is a checkout the remote
# decided the shape of; and three separate files - .gitignore,
# core.excludesFile, .gitattributes - can make every step exit 0 and move
# nothing. Unit suites cover each of those. What only this leg can ask is
# whether the JOURNEY still works over it, because every promise the stages
# above make is a promise about a Destination that behaves like a filesystem.
#
# The origin is a bare repository on local disk: no network, no credentials,
# and the same code path a real remote takes.


def make_bare_origin(tmp_path) -> pathlib.Path:
    origin = tmp_path / "origin.git"
    subprocess.run(["git", "init", "--quiet", "--bare", str(origin)],
                   check=True)
    return origin


def committed_bytes(origin) -> dict:
    """{path: bytes} for everything at the bare repository's HEAD.

    Read with git's own plumbing rather than through carryon's reader, for
    the reason `carried_bytes` walks the directory Archive's files: what is
    being asked is what reached the ARCHIVE, and carryon's reader answers off
    a clone it maintains itself - which is exactly the cache a committed
    ignore rule leaves serving bytes the remote never got.
    """
    listing = subprocess.run(
        ["git", "-C", str(origin), "ls-tree", "-r", "-z", "--name-only",
         "HEAD"], capture_output=True, text=True)
    if listing.returncode != 0:
        return {}
    found = {}
    for path in listing.stdout.split("\0"):
        if not path:
            continue
        blob = subprocess.run(
            ["git", "-C", str(origin), "cat-file", "-p", f"HEAD:{path}"],
            capture_output=True)
        assert blob.returncode == 0, f"HEAD names {path} and cannot show it"
        found[path] = blob.stdout
    return found


def test_the_whole_journey_works_against_a_git_destination(tmp_path, capsys):
    """init, push, pair, join, pull, push back, pull back - over a bare repo.

    The same two homes and the same trees as stage 1-4, so what differs is the
    Destination and nothing else. Every assertion here is one the directory
    journey already makes; a promise that holds over a filesystem and not over
    git is a promise carryon does not keep, and the README offers a private
    git repository as the ordinary place to put an Archive.
    """
    origin = make_bare_origin(tmp_path)
    home_a = build_home_a(tmp_path)
    home_b = build_home_b(tmp_path)
    spec = str(origin)

    with time_limit(JOURNEY_LIMIT):
        assert sync.init(ns(dest=spec, machine="mac-a"), home_a) == 0
        recovery = re.search(RECOVERY_KEY, capsys.readouterr().out).group(0)
        assert sync.push(ns(apply=True), home_a) == 0
        push_out = capsys.readouterr().out
    assert "git repository" in push_out, \
        "the push did not go over the git Destination"
    assert "possible secrets in 1 History file" in push_out, \
        "the History credential stopped being reported over git (ADR-0001)"

    # -- what actually reached the remote, read with git's own plumbing ------
    stored = committed_bytes(origin)
    assert archive.INDEX_KEY in stored, \
        "the Index never reached the bare repository"
    assert len([k for k in stored if k.startswith(archive.SESSIONS_PREFIX)]) \
        == 3, "not every Session was committed and pushed"
    # The Setup is one sealed object since ADR-0014, and over git that makes
    # this assertion stronger rather than merely different. It used to read a
    # plaintext settings.json back out of the commit to prove git had not
    # rewritten the Setup's bytes - the CRLF filter and .gitattributes being
    # exactly what stage 13 exists to catch. Unsealing the committed bytes
    # proves the same thing far less forgivingly: a filter that changes one
    # byte of ciphertext does not produce slightly wrong settings, it fails
    # authentication outright. So this is the byte-fidelity claim and the
    # 'nothing is in the clear' claim in one.
    setup_key = archive.setup_key("mac-a")
    assert setup_key in stored, \
        "the sealed Setup never reached the bare repository"
    assert [k for k in stored if k.startswith(archive.SETUPS_PREFIX)] == \
        [setup_key], \
        "the commit holds a Setup path besides the one sealed object"
    assert b'{"model": "opus"}' not in stored[setup_key], \
        "the Setup reached the remote in the clear"
    master = crypto.parse_recovery_key(recovery)
    committed_setup = crypto.unseal(stored[setup_key], master,
                                    archive.setup_label("mac-a"))
    members = dict(archive.tar_members(committed_setup, setup_key))
    assert members.get("claude/settings.json") == b'{"model": "opus"}', \
        "the Setup came back through git with its bytes changed"
    assert all(key.startswith("carryon/") for key in stored), \
        f"the commit holds something that is not an Archive object: {stored}"

    # -- pair, join, pull ----------------------------------------------------
    with time_limit(JOURNEY_LIMIT):
        assert sync.pair(ns(), home_a) == 0
        code = re.search(PAIR_CODE, capsys.readouterr().out).group(1)
        assert sync.init(ns(dest=spec, join=code, machine="box-b"),
                         home_b) == 0
        capsys.readouterr()
        # 2: U3 lands divergent over git exactly as it does over a
        # directory - ADR-0012's exit code.
        assert sync.pull(ns(apply=True), home_b) == 2
    pull_out = capsys.readouterr().out
    assert "Pulling from git repository" in pull_out

    cwd_app_b = str(home_b / PROJ_APP)
    app_b = home_b / ".claude" / "projects" / rekey.encode_project_dir(
        cwd_app_b)
    lines = (app_b / (U1 + ".jsonl")).read_text().splitlines()
    assert json.loads(lines[0])["cwd"] == cwd_app_b, \
        "the History came down un-re-keyed over git"
    assert (app_b / U1 / "subagents" / "sub-1.jsonl").is_file()
    assert (app_b / U1 / "workflows" / "run-1" / "journal.jsonl").is_file()
    assert f"{cwd_app_b}/docs" in (app_b / "memory" / "MEMORY.md").read_text()
    assert (home_b / ".claude" / "CLAUDE.md").read_text() == "Answer briefly.\n"
    assert (home_b / ".claude" / "settings.json").is_symlink(), \
        "the dotfiles link stopped being deferred to over git (ADR-0007)"
    own = (home_b / ".claude" / "projects"
           / rekey.encode_project_dir(str(home_b / "work/notes")))
    assert (own / (UB + ".jsonl")).is_file(), "B's own Session was deleted"
    conflict = home_b / ".carryon" / "conflicts" / U3 / (U3 + ".jsonl")
    assert conflict.is_file(), "the divergent copy was not kept aside"

    # -- back up from B, and down again to A ---------------------------------
    with time_limit(JOURNEY_LIMIT):
        assert sync.push(ns(apply=True), home_b) == 0
        back = capsys.readouterr().out
        assert sync.pull(ns(apply=True, verbose=True), home_a) == 0
        home_again = capsys.readouterr().out
    assert "History: 1 Session pushed (2 unchanged, 1 skipped)" in back
    assert "new      " + UB in home_again, \
        "B's own Session never came back down to A over git"
    own_a = (home_a / ".claude" / "projects"
             / rekey.encode_project_dir(str(home_a / "work/notes")))
    assert (own_a / (UB + ".jsonl")).is_file()

    # -- the Archive is machine-neutral, in the bytes the remote holds -------
    #
    # Over git this is a claim about the COMMIT rather than about the working
    # tree: an attribute or a filter changes the bytes between the two, and
    # what every other machine clones is the commit.
    stored = committed_bytes(origin)
    spellings = home_spellings(home_a) + home_spellings(home_b)
    for key, blob in stored.items():
        for form in spellings:
            assert form not in key, f"a home path names the object {key}"
            assert form.encode("utf-8") not in blob, \
                f"a home path is in the bytes of {key}"
        for uuid in ALL_UUIDS:
            assert uuid not in key, f"a Session UUID names the object {key}"

    # -- and a machine that has never pushed opens it with the recovery key --
    #
    # A third clone, so what is proved is that the ARCHIVE is readable rather
    # than that either participant's own cache is.
    reader = GitDestination(spec, home=tmp_path / "reader-home")
    with time_limit(JOURNEY_LIMIT):
        index = archive.load_index(reader, master)
    assert set(index["sessions"]) == {U1, U2, U3, UB}
    assert set(index["setups"]) == {"mac-a", "box-b"}
    for uuid, meta in index["sessions"].items():
        plain = crypto.unseal(reader.read(meta["object"]), master,
                              archive.session_label(uuid))
        with tarfile.open(fileobj=io.BytesIO(plain)) as tar:
            assert tar.getmembers(), f"the object for {uuid} holds no member"
        for form in spellings:
            assert form.encode("utf-8") not in plain, \
                f"a home path survived into the sealed object for {uuid}"

    # The Setups are swept the same way, and the reason is the one ADR-0014
    # created across this whole suite: the loop above opens Sessions because
    # ciphertext shows nothing, and until the Setup was sealed it needed no
    # such treatment - the commit sweep over `stored` read it in the clear.
    # That sweep now walks ciphertext for this half and would pass with a home
    # path restored, so the only place left that can see into a Setup is here.
    # Both machines, because each neutralises its OWN home and the bug worth
    # catching is the second one inheriting the first one's spellings.
    for machine in index["setups"]:
        plain = crypto.unseal(reader.read(archive.setup_key(machine)), master,
                              archive.setup_label(machine))
        with tarfile.open(fileobj=io.BytesIO(plain)) as tar:
            assert tar.getmembers(), f"{machine}'s Setup holds no member"
        for form in spellings:
            assert form.encode("utf-8") not in plain, \
                f"a home path survived into the sealed Setup for {machine}"
