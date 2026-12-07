"""`carryon handover`'s Setup half: Codex's instructions and MCP servers, through Claude
Code's own front doors (ADR-0018).

~/.codex/AGENTS.md is imported from ~/.claude/CLAUDE.md rather than copied, so it stays Codex's
file. Each MCP server in ~/.codex/config.toml is added with `claude mcp add-json`, so Claude
Code decides where its own config lives. A server Claude Code has no shape for is named and
left out.
"""

import json
import re
import shutil
import subprocess
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from carryon import config, fs, secrets
from carryon.model import is_list, is_object
from carryon.text import counted, printable

IMPORT_LINE = "@~/.codex/AGENTS.md"
_CLAUDE_MD = "~/.claude/CLAUDE.md"
_CODEX_CONFIG = "~/.codex/config.toml"
# Codex keys carried into Claude Code's server JSON, by transport.
STDIO_KEYS = {"command", "args", "env"}
HTTP_KEYS = {"url", "http_headers"}
# Keys that change nothing about how the server is reached.
QUIET_KEYS = {"enabled", "startup_timeout_sec", "startup_timeout_ms", "tool_timeout_sec"}
_SERVER_NAME = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_-]*$")

Refused = tuple[str, str]  # (what, why)
Added = Literal["added", "already", "refused"]


def hand_over(home: Path, *, apply: bool) -> tuple[list[str], list[Refused]]:
    """(lines to print, what was refused): the instructions, then the MCP servers."""
    identities = config.state_identities(home)
    line, refused = _instructions(home, identities, apply=apply)
    said, servers_refused = _mcp_servers(home, identities, apply=apply)
    every = ([refused] if refused else []) + servers_refused
    return ([*([line] if line else []), *_refused_lines([refused] if refused else []), *said,
             *_refused_lines(servers_refused)], every)


def _refused_lines(refused: list[Refused]) -> list[str]:
    return [f"  not handed over  {printable(what)} - {why}" for what, why in refused]


# --- the instructions --------------------------------------------------------------------------


def _instructions(home: Path, identities: config.StateIdentities, *,
                  apply: bool) -> tuple[str | None, Refused | None]:
    """(said, refused) about reaching ~/.codex/AGENTS.md from Claude Code."""
    agents = home / ".codex" / "AGENTS.md"
    if not agents.exists():
        return None, None
    text = _claude_md(home, agents, identities)
    if not isinstance(text, str):
        return None, text
    if any(line.strip() in {IMPORT_LINE, f"@{agents}"} for line in text.splitlines()):
        return f"{_CLAUDE_MD} already imports ~/.codex/AGENTS.md.", None
    why = _import_agents(home, text) if apply else None
    return ((None, (_CLAUDE_MD, why)) if why is not None else
            (f"{_CLAUDE_MD} {'now imports' if apply else 'would import'} ~/.codex/AGENTS.md.",
             None))


def _claude_md(home: Path, agents: Path, identities: config.StateIdentities) -> str | Refused:
    """CLAUDE.md as it stands ('' when there is none), once AGENTS.md is known to be readable."""
    _, why = config.read_carryable(agents, home, identities)
    if why is not None:
        return "~/.codex/AGENTS.md", why
    claude_md = home / ".claude" / "CLAUDE.md"
    if not claude_md.exists() and not claude_md.is_symlink():
        return ""
    data, why = config.read_carryable(claude_md, home, identities)
    return (_CLAUDE_MD, why or "") if data is None else data.decode("utf-8", errors="replace")


def _import_agents(home: Path, text: str) -> str | None:
    joined = (text + ("\n" if text and not text.endswith("\n") else "") + ("\n" if text else "")
              + IMPORT_LINE + "\n")
    return fs.write_owned(home / ".claude" / "CLAUDE.md", joined.encode("utf-8"), home)


# --- the MCP servers ---------------------------------------------------------------------------


def _claude_server(server: object) -> tuple[dict[str, object], list[str]] | str:
    """(Claude Code's JSON for the server, the Codex keys left out), or why it is not carried."""
    why = _server_refusal(server)
    if why is not None or not is_object(server):
        return why or "it is not a table"
    spec = _stdio(server) or _http(server)
    if spec is None:
        return "it names neither a command nor a url"
    carried = STDIO_KEYS if spec["type"] == "stdio" else HTTP_KEYS
    return spec, sorted(set(server) - carried - QUIET_KEYS)


def _server_refusal(server: object) -> str | None:
    if not is_object(server):
        return "it is not a table"
    if server.get("enabled") is False:
        return "it is turned off in Codex"
    if server.get("bearer_token_env_var") or server.get("env_http_headers"):
        return "it reads its token from the environment; add it with `claude mcp add` by hand"
    return None


def _stdio(server: dict[str, object]) -> dict[str, object] | None:
    command, args, env = server.get("command"), server.get("args"), server.get("env")
    if not isinstance(command, str):
        return None
    spec: dict[str, object] = {"type": "stdio", "command": command,
                               "args": [str(a) for a in args] if is_list(args) else []}
    if is_object(env) and env:
        spec["env"] = {key: str(value) for key, value in env.items()}
    return spec


def _http(server: dict[str, object]) -> dict[str, object] | None:
    url, headers = server.get("url"), server.get("http_headers")
    if not isinstance(url, str):
        return None
    spec: dict[str, object] = {"type": "http", "url": url}
    if is_object(headers):
        spec["headers"] = {key: str(value) for key, value in headers.items()}
    return spec


def _claude_mcp_add(name: str, spec: dict[str, object]) -> tuple[Added, str]:
    exe = shutil.which("claude")
    if exe is None:
        return "refused", "the claude command is not on PATH"
    try:
        done = subprocess.run([exe, "mcp", "add-json", "--scope", "user", name, json.dumps(spec)],
                              capture_output=True, text=True, timeout=60,
                              stdin=subprocess.DEVNULL, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        return "refused", str(exc)
    said = (done.stdout + done.stderr).strip()
    if done.returncode == 0 or "already exists" in said:
        return ("added" if done.returncode == 0 else "already"), said
    return "refused", said.splitlines()[0] if said else f"claude exited {done.returncode}"


def _codex_servers(home: Path, identities: config.StateIdentities) -> dict[str, object] | str:
    """Codex's MCP servers ({} when it has no config), or why they would not read."""
    path = home / ".codex" / "config.toml"
    if not path.exists():
        return {}
    data, why = config.read_carryable(path, home, identities)
    if data is None:
        return why or ""
    try:
        servers: object = (tomllib.loads(data.decode("utf-8", errors="replace"))
                           .get("mcp_servers") or {})
    except (ValueError, RecursionError) as exc:
        return f"it does not parse ({exc})"
    return servers if is_object(servers) else "mcp_servers is not a table"


@dataclass(frozen=True)
class _Outcome:
    added: Added
    why: str = ""  # when refused
    notes: tuple[str, ...] = ()  # what to say about one that was added


def _add_server(label: str, name: str, server: object, *, apply: bool) -> _Outcome:
    if not _SERVER_NAME.match(name):
        return _Outcome("refused", "Claude Code does not take that name")
    made = _claude_server(server)
    if isinstance(made, str):
        return _Outcome("refused", made)
    spec, left = made
    added, detail = _claude_mcp_add(name, spec) if apply else ("added", "")
    hits = secrets.scan(json.dumps(spec).encode())
    notes = ([(f"  {label}: left out {', '.join(map(printable, left))}, which Claude Code has "
              "no place for")] if left else [])
    if hits:
        notes.append(f"  {label} holds what looks like a credential ({', '.join(hits)}); it is "
                     "in Claude Code's config too")
    return _Outcome(added, detail, tuple(notes))


def _mcp_servers(home: Path, identities: config.StateIdentities, *,
                 apply: bool) -> tuple[list[str], list[Refused]]:
    servers = _codex_servers(home, identities)
    if isinstance(servers, str):
        return [], [(_CODEX_CONFIG, servers)]
    outcomes = [(label, _add_server(label, name, server, apply=apply))
                for name, server in sorted(servers.items())
                for label in [f"MCP server {printable(name)}"]]
    added = sum(1 for _, o in outcomes if o.added == "added")
    already = sum(1 for _, o in outcomes if o.added == "already")
    said = [note for _, o in outcomes if o.added == "added" for note in o.notes]
    if added or already:
        said.insert(0, f"{'Added' if apply else 'Would add'} {counted(added, 'MCP server')} "
                    "to Claude Code" + (f"; {already} already there" if already else "") + ".")
    return said, [(label, o.why) for label, o in outcomes if o.added == "refused"]
