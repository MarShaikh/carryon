"""What .github/scope.py lets CI skip.

A wrong rule there fails quietly: the job it drops reports skipped, and a
skipped job reads as green. So the cases a skip must never reach are written
down here.
"""

import importlib.util
import pathlib

SCRIPT = pathlib.Path(__file__).resolve().parents[1] / ".github" / "scope.py"
_spec = importlib.util.spec_from_file_location("ci_scope", SCRIPT)
assert _spec is not None and _spec.loader is not None
scope_module = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(scope_module)
scope = scope_module.scope

EVERYTHING = {"gate": True, "suite": True, "interop": True}
NOTHING = {"gate": False, "suite": False, "interop": False}


def test_a_change_to_carryon_runs_every_job():
    assert scope(["carryon/fs.py"]) == EVERYTHING
    assert scope(["carryon/destinations/git_repo.py"]) == EVERYTHING


def test_a_markdown_file_inside_carryon_is_still_carryon():
    assert scope(["carryon/notes.md"]) == EVERYTHING


def test_a_docs_only_change_runs_nothing():
    assert scope(["README.md", "docs/adr/0019-x.md", "CONTEXT.md", "LICENSE"]) == NOTHING


def test_agent_settings_run_nothing():
    assert scope([".claude/settings.json"]) == NOTHING


def test_a_tests_only_change_runs_the_suite_alone():
    assert scope(["tests/test_fs.py"]) == {"gate": False, "suite": True, "interop": False}


def test_each_ci_script_runs_the_job_that_uses_it():
    assert scope([".github/gate.py"]) == {"gate": True, "suite": False, "interop": False}
    assert scope([".github/interop.py"]) == {"gate": False, "suite": False, "interop": True}


def test_a_file_no_rule_names_runs_everything():
    for path in ("pyproject.toml", ".github/workflows/tests.yml", ".github/scope.py",
                 "uv.lock", "Makefile", "some/new/dir/file.py"):
        assert scope([path]) == EVERYTHING, path


def test_one_file_that_needs_everything_wins_over_docs():
    assert scope(["README.md", "pyproject.toml"]) == EVERYTHING


def test_no_paths_at_all_runs_everything():
    assert scope([]) == EVERYTHING
