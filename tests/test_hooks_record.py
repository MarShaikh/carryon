"""What the session-end job leaves in ~/.carryon (hook_record), asked directly: the job runs in
a detached process, so what it writes is the only place a failure can be read."""

import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from carryon import hook_record  # noqa: E402


def test_a_line_holding_a_lone_surrogate_is_logged_rather_than_raised(tmp_path):
    """A non-UTF-8 path decodes to a lone surrogate, and an exception's text can carry one into
    the line. No strict encoder takes it, and a raise here is a crash out of a hook that must
    never fail the agent (ADR-0019)."""
    hook_record.log(tmp_path, "session end: push failed - /tmp/caf\udce9 would not read")

    logged = (tmp_path / ".carryon" / "hook.log").read_bytes().decode("utf-8")
    assert "push failed" in logged
    assert "\\udce9" in logged, logged


def test_a_recorded_time_is_shown_through_printable(tmp_path):
    (tmp_path / ".carryon").mkdir()
    (tmp_path / ".carryon" / "hook.json").write_text(json.dumps(
        {"at": "2026-12-07T10:\u001b[2J", "failed": "it broke"}))

    said = hook_record.last_failure(tmp_path)

    assert "\u001b" not in said, said
    assert "it broke" in said
