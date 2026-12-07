"""`carryon handover` - carry Codex over to Claude Code (ADR-0018).

Codex's own `/import` already carries a Claude Code install into Codex, so
that direction is named and nothing else. The other direction has no
importer, so each Codex rollout becomes a new Claude Code Session holding the
conversation only: user and assistant turns as plain text, each tool call
folded into the assistant's turn as one line, and Codex's reasoning left
behind because it is stored encrypted. The Setup goes through Claude Code's
own front doors: ~/.codex/AGENTS.md is imported from ~/.claude/CLAUDE.md, and
each MCP server in ~/.codex/config.toml is added with `claude mcp add-json`.

What is written is the oldest and plainest part of Claude Code's format,
checked by resuming two real rollouts with `claude --resume`: alternating
user and assistant records, each with uuid, parentUuid, sessionId,
timestamp, cwd and one text block. None of a live record's other fields was
needed, and the less of the format this writes, the less of it can move.

The non-obvious decisions:

  the new UUID  is derived from the Codex one (uuid5), never random. Handing
                the same Session over twice then lands on the same name, and
                an exclusive write refuses the second - so nothing records
                what was handed over, and nothing can lose that record. The
                file is Claude Code's once written: resuming it appends, and
                carryon never writes it again.
  drift         every record kind this was checked against is listed below.
                A kind outside the list is left out and named, with an issue
                link carrying the kinds and the versions - never content. A
                Codex or Claude Code release newer than the one checked is
                said once, because that is when an unknown kind becomes
                likely, not proof that one is there.
  the source    is read through the gate every other leg uses and never
                written: the rollout stays resumable in Codex afterwards.

Touches no Destination and needs no key: nothing leaves this machine.
"""

import argparse
import collections
import json
import re
import shutil
import subprocess
import urllib.parse
import uuid as uuidlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import NamedTuple

from carryon import config, discovery, fs, handover_setup, rekey
from carryon.adapters import ADAPTERS, is_installed
from carryon.commands import common
from carryon.history import rel_to_home
from carryon.model import is_list, is_object
from carryon.text import counted, printable

CHECKED_AGAINST = {"codex": "0.128", "claude-code": "2.1"}
TOOL_OUTPUT_CHARS = 300
ISSUES = "https://github.com/MarShaikh/carryon/issues/new"
NAMESPACE = uuidlib.UUID("3b0c5c4e-6f2a-5d7e-9c41-0a8f2e6d1b37")

Kind = tuple[str | None, str | None]  # (record type, payload type)

# (record type, payload type) -> what becomes of it. Anything not here is left out and named,
# which is the whole drift check.
TEXT: dict[Kind, str] = {("event_msg", "user_message"): "user",
                         ("event_msg", "agent_message"): "assistant"}
CALLS: set[Kind] = {("response_item", "function_call"), ("response_item", "custom_tool_call"),
                    ("response_item", "web_search_call")}
OUTPUTS: set[Kind] = {("response_item", "function_call_output"),
                      ("response_item", "custom_tool_call_output")}
LEFT_BEHIND: set[Kind] = {
    # Encrypted, so there is nothing to carry.
    ("response_item", "reasoning"), ("event_msg", "agent_reasoning"),
    # The same turns as user_message and agent_message, plus the developer and environment
    # preamble Codex injects - carried once, from the events.
    ("response_item", "message"),
    # Bookkeeping about the run rather than the conversation.
    ("session_meta", None), ("turn_context", None),
    ("event_msg", "token_count"), ("event_msg", "task_started"),
    ("event_msg", "task_complete"), ("event_msg", "turn_aborted"),
    # Duplicates of a call's output, already carried from OUTPUTS.
    ("event_msg", "exec_command_end"), ("event_msg", "patch_apply_end"),
    ("event_msg", "web_search_end"),
}
_PATCHED = re.compile(r"^\*\*\* (?:Add|Update|Delete) File: (.+)$", re.MULTILINE)


class Turn(NamedTuple):
    role: str  # "user" or "assistant"
    text: str
    stamp: object  # the record's timestamp, carried as it was written


class Conversation(NamedTuple):
    turns: list[Turn]
    meta: dict[str, object]  # the rollout's session_meta payload
    unknown: collections.Counter[str]  # record kinds left out because they are not known



def _name(value: object) -> str | None:
    return None if value is None else str(value)


@dataclass
class _Reading:
    turns: list[Turn] = field(default_factory=list[Turn])
    meta: dict[str, object] = field(default_factory=dict[str, object])
    calls: dict[str, str] = field(default_factory=dict[str, str])  # call_id -> its note
    unknown: collections.Counter[str] = field(default_factory=collections.Counter[str])

    def take(self, line: str) -> None:
        try:
            record: object = json.loads(line)
        except (ValueError, RecursionError):
            record = None
        if not is_object(record):
            self.unknown["unreadable line"] += 1
            return
        given = record.get("payload")
        payload = given if is_object(given) else {}
        kind = (_name(record.get("type")), _name(payload.get("type")) if is_object(given) else None)
        stamp = record.get("timestamp")
        if kind == ("session_meta", None):
            self.meta = payload
        if kind in TEXT:
            self.turns.append(Turn(TEXT[kind], str(payload.get("message") or ""), stamp))
        elif kind in CALLS:
            self._call(payload, stamp)
        elif kind in OUTPUTS:
            self._output(payload, stamp)
        elif kind not in LEFT_BEHIND:
            self.unknown["/".join(part for part in kind if part)] += 1

    def _call(self, payload: dict[str, object], stamp: object) -> None:
        said, call_id = _call_line(payload), payload.get("call_id")
        if call_id:
            self.calls[json.dumps(call_id)] = said
        else:
            self.turns.append(Turn("assistant", f"[{said}]", stamp))

    def _output(self, payload: dict[str, object], stamp: object) -> None:
        said = self.calls.pop(json.dumps(payload.get("call_id")), "tool call")
        out = str(payload.get("output") or "").strip()
        if len(out) > TOOL_OUTPUT_CHARS:
            out = out[:TOOL_OUTPUT_CHARS] + " …"
        self.turns.append(Turn("assistant", f"[ran {said}]\n{out}".rstrip(), stamp))


def _call_line(payload: dict[str, object]) -> str:
    """One line for a tool call: what it ran, or the files a patch touched."""
    name, kind = str(payload.get("name") or payload.get("type")), payload.get("type")
    if kind == "web_search_call":
        action = payload.get("action")
        query = action.get("query") if is_object(action) else None
        return f"searched the web: {query}" if query else "searched the web"
    if kind == "custom_tool_call":
        files = [str(f) for f in _PATCHED.findall(str(payload.get("input") or ""))]
        return f"{name}: {', '.join(files)}" if files else name
    command = _command(payload.get("arguments"))
    return f"{name}: {command}" if command else name


def _command(arguments: object) -> str | None:
    try:
        args: object = json.loads(arguments) if isinstance(arguments, str) and arguments else {}
    except (ValueError, RecursionError):
        return None
    command = (args.get("cmd") or args.get("command")) if is_object(args) else None
    if is_list(command):
        return " ".join(str(part) for part in command)
    return str(command) if command else None


def conversation(data: bytes) -> Conversation:
    """The turns a rollout holds, its session_meta, and the record kinds it left out."""
    reading = _Reading()
    for line in data.decode("utf-8", errors="replace").splitlines():
        reading.take(line)
    return Conversation(_merged(reading.turns), reading.meta, reading.unknown)


def _merged(turns: list[Turn]) -> list[Turn]:
    """Empty turns dropped, a role's consecutive turns joined, and a user turn first, which is
    how Claude Code's format starts."""
    merged: list[Turn] = []
    for turn in (t for t in turns if t.text.strip()):
        if merged and merged[-1].role == turn.role:
            merged[-1] = merged[-1]._replace(text=f"{merged[-1].text}\n\n{turn.text}")
        else:
            merged.append(turn)
    if merged and merged[0].role != "user":
        merged.insert(0, Turn("user", "(continuing a Codex session)", merged[0].stamp))
    return merged


def claude_session(turns: list[Turn], session_id: str, cwd: str) -> bytes:
    """The turns as Claude Code's oldest, plainest records, each the previous one's child."""
    lines: list[str] = []
    parent: str | None = None
    for index, (role, text, stamp) in enumerate(turns):
        me = str(uuidlib.uuid5(NAMESPACE, f"{session_id}/{index}"))
        message: dict[str, object] = {"role": role, "content": [{"type": "text", "text": text}]}
        if role == "assistant":
            message |= {"id": f"msg_handover_{me[:8]}", "type": "message",
                        "model": "codex-handover", "stop_reason": "end_turn"}
        lines.append(json.dumps({
            "type": role, "uuid": me, "parentUuid": parent, "sessionId": session_id,
            "timestamp": stamp, "cwd": cwd, "isSidechain": False, "userType": "external",
            "message": message}, ensure_ascii=False))
        parent = me
    return ("\n".join(lines) + "\n").encode("utf-8")


def target_id(codex_uuid: str) -> str:
    """The Session's new UUID: derived, so handing it over twice lands on the same name."""
    return str(uuidlib.uuid5(NAMESPACE, f"codex:{codex_uuid}"))



def _claude_version() -> str | None:
    exe = shutil.which("claude")
    if exe is None:
        return None
    try:
        out = subprocess.run([exe, "--version"], capture_output=True, text=True, timeout=15,
                             check=False).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    match = re.search(r"\d+\.\d+\.\d+", out or "")
    return match.group(0) if match else None


def _newer(version: str | None, checked: str) -> bool:
    if not version:
        return False
    try:
        have = tuple(int(p) for p in version.split(".")[:2])
        want = tuple(int(p) for p in checked.split(".")[:2])
    except ValueError:
        return True
    return have > want


def _issue_link(unknown: collections.Counter[str], codex_versions: set[str],
                claude_version: str | None) -> str:
    """An issue carrying the kinds and the versions - never content."""
    body = ("Record kinds `carryon handover` left out:\n\n"
            + "\n".join(f"- `{kind}` ({count})" for kind, count in sorted(unknown.items()))
            + f"\n\nCodex: {', '.join(sorted(codex_versions)) or 'unknown'}"
            + f"\nClaude Code: {claude_version or 'unknown'}\n")
    query = urllib.parse.urlencode({"title": "handover: Codex record kinds it does not know",
                                    "body": body})
    return f"{ISSUES}?{query}"



@dataclass(frozen=True)
class _Handing:
    """One Codex rollout, and the Claude Code Session it becomes."""

    rel: str  # the rollout, home-relative
    target: Path
    session_id: str
    cwd: str
    turns: list[Turn]


@dataclass
class _Plan:
    sessions: list[_Handing] = field(default_factory=list[_Handing])
    skipped: list[tuple[str, str]] = field(default_factory=list[tuple[str, str]])
    unknown: collections.Counter[str] = field(default_factory=collections.Counter[str])
    versions: set[str] = field(default_factory=set[str])  # the Codex versions that wrote them


def _plan(home: Path) -> _Plan:
    found = discovery.discover(home, [ADAPTERS["codex"]])
    plan = _Plan(skipped=[*found.unreadable, *((rel, config.WHY_STATE) for rel in found.withheld)])
    identities = config.state_identities(home)
    for session in found.of("sessions"):
        source = home / session.project_dir / session.main
        taken = _take(session, source, home, identities, plan)
        if isinstance(taken, str):
            plan.skipped.append((rel_to_home(source, home), taken))
        else:
            plan.sessions.append(taken)
    return plan


def _take(session: discovery.Tree, source: Path, home: Path,
          identities: config.StateIdentities, plan: _Plan) -> _Handing | str:
    """The Session to write, or why there is none. Notes what it left out in `plan`."""
    if session.cwd is None:
        return "it recorded no project folder"
    data, why = config.read_carryable(source, home, identities)
    if data is None:
        return why or "it would not read"
    talk = conversation(data)
    plan.unknown.update(talk.unknown)
    version = talk.meta.get("cli_version")
    if version:
        plan.versions.add(str(version))
    if not talk.turns:
        return "it holds no conversation"
    session_id = target_id(session.key)
    target = (home / ".claude" / "projects" / rekey.encode_project_dir(session.cwd)
              / f"{session_id}.jsonl")
    return _Handing(rel_to_home(source, home), target, session_id, session.cwd, talk.turns)


@dataclass
class _Wrote:
    written: list[_Handing] = field(default_factory=list[_Handing])
    already: list[_Handing] = field(default_factory=list[_Handing])
    refused: list[tuple[str, str]] = field(default_factory=list[tuple[str, str]])


def _write(sessions: list[_Handing], home: Path, *, apply: bool) -> _Wrote:
    """Each Session written exclusively: one already there is never written again."""
    wrote = _Wrote()
    for s in sessions:
        if s.target.exists():
            wrote.already.append(s)
            continue
        why = (fs.write_owned(s.target, claude_session(s.turns, s.session_id, s.cwd), home,
                              policy="new") if apply else None)
        if why is None:
            wrote.written.append(s)
        else:
            wrote.refused.append((s.rel, why))
    return wrote


def _session_lines(wrote: _Wrote, skipped: list[tuple[str, str]], home: Path, *,
                   apply: bool, verbose: bool) -> list[str]:
    already = f"; {len(wrote.already)} already handed over" if wrote.already else ""
    lines = [(f"{'Handed over' if apply else 'Would hand over'} {len(wrote.written)} Codex "
             f"Session(s) to Claude Code{already}.")]
    if verbose:
        lines += [f"  {'wrote' if apply else 'write'}  ~/{printable(rel_to_home(s.target, home))}"
                  f"  <- ~/{printable(s.rel)} ({counted(len(s.turns), 'turn')})"
                  for s in wrote.written]
        lines += [f"  already  ~/{printable(rel_to_home(s.target, home))}" for s in wrote.already]
    lines += [f"  not handed over  ~/{printable(rel)} - {why}"
              for rel, why in [*skipped, *wrote.refused]]
    if wrote.written:
        lines.append("Each one holds the conversation, with tool calls as one-line notes. "
                     "Codex's reasoning is encrypted and stays behind.")
    return lines


def _drift_lines(plan: _Plan, claude_version: str | None) -> list[str]:
    """Said once, because a newer release is when an unknown kind becomes likely."""
    newer = [f"Codex {v}" for v in sorted(plan.versions) if _newer(v, CHECKED_AGAINST["codex"])]
    if _newer(claude_version, CHECKED_AGAINST["claude-code"]):
        newer.append(f"Claude Code {claude_version}")
    lines = ([(f"This was checked against Codex {CHECKED_AGAINST['codex']} and Claude Code "
              f"{CHECKED_AGAINST['claude-code']}; this machine has {', '.join(newer)}.")]
             if newer else [])
    if plan.unknown:
        kinds = ", ".join(f"{printable(k)} ({n})" for k, n in sorted(plan.unknown.items()))
        lines.append(f"Left out record kinds carryon does not know: {kinds}. If a Session looks "
                     "wrong in Claude Code, please report it (no content is included):\n  "
                     + _issue_link(plan.unknown, plan.versions, claude_version))
    return lines


def run(args: argparse.Namespace, home: Path) -> int:
    home = Path(home)
    way = (common.text(args, "source") or "", common.text(args, "target") or "")
    if way == ("claude-code", "codex"):
        print("Codex brings a Claude Code setup over itself, Sessions included: start `codex` "
              "and type /import.")
        return 0
    if way != ("codex", "claude-code"):
        raise SystemExit(f"refusing to hand over from {printable(way[0])} to "
                         f"{printable(way[1])}: carryon hands over from codex to claude-code. "
                         "From claude-code to codex, use Codex's own /import.")
    if not is_installed("claude-code", home):
        raise SystemExit("Claude Code is not set up on this machine (no ~/.claude). Run "
                         "`claude` once, then hand over.")
    apply = common.flag(args, "apply")
    plan = _plan(home)
    claude_version = _claude_version()
    wrote = _write(plan.sessions, home, apply=apply)
    print("\n".join([*_session_lines(wrote, plan.skipped, home, apply=apply,
                                     verbose=common.flag(args, "verbose")),
                     *_drift_lines(plan, claude_version)]))
    said, refused = handover_setup.hand_over(home, apply=apply)
    for line in said:
        print(line)
    if not apply:
        print("\nDry run. Re-run with --apply to write them.")
    elif wrote.written:
        print("\nResume one with `claude --resume` from its project folder.")
    return 1 if wrote.refused or refused else 0
