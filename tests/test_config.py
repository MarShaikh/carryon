"""The config: parse_config and dump_config, load/save, excludes and handpicked paths (ADR-0008)."""

import json
import pathlib
import sys

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from carryon import config, setup  # noqa: E402
from carryon.model import (  # noqa: E402
    CAPABILITY, CONFIG, Adapter, Config, File, Tree, apply_excludes, dump_config, parse_config,
)


def build_home(tmp_path) -> pathlib.Path:
    home = tmp_path / "home"
    home.mkdir()
    return home


# --- parse_config / dump_config ---------------------------------------------

def test_missing_file_yields_defaults(tmp_path):
    cfg = config.load(build_home(tmp_path))
    assert cfg.destination == ""
    assert cfg.machine, "machine must default to a hostname, not empty"
    assert cfg.excludes == ()
    assert cfg.carry == ()


def test_save_then_load_round_trips(tmp_path):
    home = build_home(tmp_path)
    cfg = Config(machine="m", destination="rclone:remote:carryon",
                 excludes=(".claude/keybindings.json",), carry=("~/.mytool",))
    config.save(cfg, home)
    assert config.load(home) == cfg


def test_the_file_keeps_its_format():
    cfg = Config(machine="m", destination="~/a", excludes=("x",), carry=("y",))
    assert json.loads(dump_config(cfg)) == {
        "version": 1, "destination": "~/a", "machine": "m", "excludes": ["x"], "carry": ["y"]}


def test_partial_file_gains_defaults():
    cfg = parse_config({"version": 1, "destination": "~/archive"})
    assert cfg.destination == "~/archive"
    assert cfg.carry == ()
    assert cfg.machine


def test_invalid_json_names_the_file(tmp_path):
    home = build_home(tmp_path)
    path = home / ".carryon" / "config.json"
    path.parent.mkdir(parents=True)
    path.write_text("{not json")
    with pytest.raises(SystemExit, match="config.json"):
        config.load(home)


@pytest.mark.parametrize(("stored", "key"), [
    ({"excldues": []}, "excldues"),          # a typo is a setting silently not applied
    ({"encrypt_all": True}, "encrypt_all"),  # retired before any published release
    ({"version": 2}, "version"),
    ({"version": True}, "version"),
    ({"destination": 7}, "destination"),
    ({"machine": ""}, "machine"),
    ({"machine": 7}, "machine"),
    ({"machine": "a/b"}, "machine"),
    ({"excludes": ".claude/*"}, "excludes"),
    ({"carry": [1]}, "carry"),
    ({"carry": [""]}, "carry"),
])
def test_a_wrong_setting_is_refused_by_name(stored, key):
    with pytest.raises(SystemExit, match=key):
        parse_config(stored)


def test_save_refuses_what_load_would(tmp_path):
    home = build_home(tmp_path)
    with pytest.raises(SystemExit):
        config.save(Config(machine="a/b"), home)
    assert not (home / ".carryon" / "config.json").exists()


# --- apply_excludes (ADR-0008) ----------------------------------------------

def fake_adapters() -> dict:
    return {"fake": Adapter(
        key="fake", name="Fake", detect=".fake", verified_against="test fixture",
        items=(File(".fake/settings.json", "fake/settings.json", CONFIG, "settings"),
               Tree(".fake/skills", "fake/skills", CAPABILITY, "skills")),
    )}


def test_apply_excludes_removes_matching_items():
    adapters = fake_adapters()
    filtered, unmatched = apply_excludes(adapters, [".fake/skills"])
    assert [i.src for i in filtered["fake"].items] == [".fake/settings.json"]
    assert unmatched == []
    assert len(adapters["fake"].items) == 2, "the registry handed in is untouched"


def test_apply_excludes_takes_glob_patterns():
    filtered, unmatched = apply_excludes(fake_adapters(), [".fake/*"])
    assert filtered["fake"].items == ()
    assert unmatched == []


def test_a_typoed_pattern_is_reported_not_silent():
    filtered, unmatched = apply_excludes(fake_adapters(), [".fake/skils"])
    assert unmatched == [".fake/skils"]
    assert len(filtered["fake"].items) == 2


def test_exclude_matching_is_case_sensitive():
    """fnmatch.fnmatch case-folds on darwin; the same config must mean the same everywhere."""
    _, unmatched = apply_excludes(fake_adapters(), [".Fake/*"])
    assert unmatched == [".Fake/*"]


# --- user_adapter (ADR-0008) ------------------------------------------------

def carrying(*raw) -> Config:
    return Config(machine="m", carry=raw)


def test_user_adapter_describes_handpicked_paths(tmp_path):
    home = build_home(tmp_path)
    (home / ".mytool").mkdir()
    (home / ".mytool" / "conf.json").write_text("{}")
    (home / ".mytoolrc").write_text("colour=on")

    adapter = config.user_adapter(carrying("~/.mytool", ".mytoolrc"), home)

    assert (adapter.key, adapter.vouched) == ("handpicked", False)
    by_src = {i.src: i for i in adapter.items}
    assert by_src[".mytool"].kind == "tree"
    assert by_src[".mytoolrc"].kind == "file"
    assert {i.category for i in adapter.items} == {CONFIG}, "handpicked joins the Setup"


def test_user_adapter_relativises_an_absolute_path_under_home(tmp_path):
    home = build_home(tmp_path)
    (home / ".mytoolrc").write_text("x")
    adapter = config.user_adapter(carrying(str(home / ".mytoolrc")), home)
    assert [i.src for i in adapter.items] == [".mytoolrc"]


@pytest.mark.parametrize("raw", ["~", "~/", "/", "//", "~/.", "."])
def test_user_adapter_refuses_the_entire_home(tmp_path, raw):
    with pytest.raises(SystemExit, match="home"):
        config.user_adapter(carrying(raw), build_home(tmp_path))


def test_user_adapter_refuses_home_spelled_absolutely(tmp_path):
    home = build_home(tmp_path)
    for raw in (str(home), str(home) + "/", str(home) + "/."):
        with pytest.raises(SystemExit, match="home"):
            config.user_adapter(carrying(raw), home)


@pytest.mark.parametrize("raw", ["~/.carryon", ".carryon", "~/.carryon/master.key"])
def test_user_adapter_refuses_carryons_own_state(tmp_path, raw):
    """master.key is bare hex no scanner matches; a Setup holding it would carry the trust root."""
    with pytest.raises(SystemExit, match=r"~/\.carryon"):
        config.user_adapter(carrying(raw), build_home(tmp_path))


@pytest.mark.parametrize("raw", ["/etc/hosts", "../otherhome/.ssh"])
def test_user_adapter_refuses_a_path_outside_home(tmp_path, raw):
    with pytest.raises(SystemExit, match="carry"):
        config.user_adapter(carrying(raw), build_home(tmp_path))


def test_handpicked_paths_feed_the_credential_scanner(tmp_path):
    home = build_home(tmp_path)
    (home / ".mytool").mkdir()
    (home / ".mytool" / "creds").write_text("sk-ant-api03-PLANTEDPLANTEDPLANTEDPLANTED")

    adapter = config.user_adapter(carrying("~/.mytool"), home)
    collected = setup.collect(home, {adapter.key: adapter}, {CONFIG})

    assert isinstance(collected, setup.Collected)
    assert collected.findings, "a credential in a handpicked path must be caught"
    assert collected.manifest.agents[adapter.key].items, \
        "the engine must have actually visited the path"
