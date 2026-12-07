"""Detect that an agent has changed its on-disk layout.

Vendors move files without notice. When that happens a path-driven tool has two
options: fail loudly, or quietly copy less than the user thinks. Mackup chose
the second by accident and broke for years before anyone could say exactly how.

`inspect` answers four questions per installed agent:
  - is anything here that this adapter has never heard of?
  - is this platform one the adapter was actually verified on?
  - is there anything here this machine will not answer about?
  - and is there anything here carryon would deliberately leave behind?

Run it before a migration, not after.

The fourth is ADR-0013's, and it is a separate line on purpose. A Development
artifact left out of a vouched tree is NOT layout drift: drift means a vendor
moved something and is a thing to look into, and this is carryon declining to
carry a test suite, which is working as intended. Reporting them together
would teach a user to read the one register that is meant to alarm them as
routine. It is asked of setup.would_decline rather than answered here, so
doctor cannot describe a Setup different from the one push produces.

The third question is the one this walk was missing, and it is the same rule
setup.tree_files and discovery._Walk already spell for theirs: $HOME is
input. A mode-000 agent directory needs no attacker - a backup restored with
the wrong owner, or an agent that once ran under sudo, produces one - and it
used to come out of `doctor` as a PermissionError from inside iterdir, before
a line had been printed. `doctor` is the command a user runs when something is
already wrong, so a traceback out of it is the one answer it must never give:
report it, name it, carry on with the other agents.

The non-obvious decision: the install check is `os.stat` here rather than the
`is_installed` every other caller uses. Path.exists() swallows exactly four
errnos - ENOENT, ENOTDIR, EBADF, ELOOP - and raises for every other one, so
"this machine will not answer about that path" reached this walk as an
exception rather than as an answer. The two agree wherever exists() can
answer at all; where it cannot, this one reports instead of raising, and a
root that is present but is not a directory is reported rather than counted
as an agent with nothing unrecognised in it.
"""

import dataclasses
import errno
import fnmatch
import stat
import sys
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path

from carryon import setup
from carryon.adapters import ADAPTERS
from carryon.model import Adapter
from carryon.text import printable


@dataclass(frozen=True)
class Agent:
    """What doctor found for one installed agent."""

    name: str
    root: str
    verified_against: str
    platforms: tuple[str, ...]
    platform_verified: bool
    unknown: tuple[str, ...] = ()  # entries no adapter item or known entry accounts for
    declined: tuple[str, ...] = ()  # Development artifacts a Setup leaves behind
    unreadable: str = ""  # why this machine would not answer about the root; "" when it did
    listed: bool = False  # the root was a directory and it listed


def _is_known(name: str, patterns: Iterable[str]) -> bool:
    return any(fnmatch.fnmatch(name, pattern) for pattern in patterns)


def _why(exc: OSError | ValueError) -> str:
    return (exc.strerror if isinstance(exc, OSError) else None) or str(exc)


def _root_state(root: Path) -> tuple[str, str]:
    """('absent' | 'dir' | 'other', why). Not Path.exists(): it raises for most errnos."""
    try:
        info = root.stat()
    except (OSError, ValueError) as exc:  # ValueError: a NUL in the path, not a name at all
        if isinstance(exc, OSError) and exc.errno in {errno.ENOENT, errno.ENOTDIR}:
            return "absent", ""
        return "other", f"this machine would not look at it ({_why(exc)})"
    if stat.S_ISDIR(info.st_mode):
        return "dir", ""
    return "other", "something that is not a directory stands here"


def _entries(root: Path) -> tuple[list[str], str]:
    try:
        return sorted(entry.name for entry in root.iterdir()), ""
    except OSError as exc:
        return [], f"this machine would not list it ({_why(exc)})"


def _declared_under(root: Path, home: Path, adapters: Mapping[str, Adapter]) -> set[str]:
    """The first component under `root` of every item any adapter declares."""
    declared: set[str] = set()
    for item in (i for a in adapters.values() for i in a.items):
        try:
            rel = (home / item.src).relative_to(root)
        except ValueError:
            continue
        if rel.parts:
            declared.add(rel.parts[0])
    return declared


def inspect(home: Path, platform: str | None = None,
            adapters: Mapping[str, Adapter] | None = None) -> dict[str, Agent]:
    """Each installed agent's layout, keyed like the adapters."""
    home, platform = Path(home), platform or sys.platform
    every = ADAPTERS if adapters is None else adapters
    report: dict[str, Agent] = {}
    for key, adapter in every.items():
        agent = _agent(adapter, home, every, platform) if adapter.detect else None
        if agent is not None:
            report[key] = agent
    return report


def _agent(adapter: Adapter, home: Path, every: Mapping[str, Adapter],
           platform: str) -> Agent | None:
    root = home / adapter.detect
    state, why = _root_state(root)
    if state == "absent":
        return None
    agent = Agent(adapter.name, str(root), adapter.verified_against, tuple(adapter.platforms),
                  platform in adapter.platforms, unreadable=why)
    if state != "dir":
        return agent
    names, why = _entries(root)
    declared = _declared_under(root, home, every)
    return dataclasses.replace(
        agent, unreadable=why, listed=not why,
        unknown=tuple(n for n in names
                      if not _is_known(n, adapter.known_entries) and n not in declared),
        declined=tuple(setup.would_decline(adapter, home)))


_DRIFT = (
    "Unrecognised entries are not an error. They mean this agent has",
    "something the adapter does not describe - usually a feature added",
    "since it was written. Check whether it is worth carrying, then add",
    "it to the adapter's items or exclude list so it stops being a",
    "surprise. Nothing unrecognised is ever captured.",
)
_DECLINING = (
    "",
    "What is left behind is not a layout change and not a loss. A",
    "Setup carries a capability, not what built it - the skill moves",
    "and the test suite that proves it works stays, the same way an",
    "exclude leaves something behind. It applies only to directories",
    "an adapter declared for you; a path you named in `carry` is",
    "carried as you named it.",
)
_BLOCKED = (
    "",
    "An unreadable path is not a layout change and not an error here.",
    "It means this machine would not answer about somewhere an agent",
    "keeps its data, so nothing below it was checked - and a push or a",
    "pull will meet the same path. Fix the permissions, or the link,",
    "before migrating.",
)
_PAD = " " * 23


def format_report(report: Mapping[str, Agent], platform: str | None = None) -> str:
    platform = platform or sys.platform
    lines = [f"Layout check on {platform}", ""]
    if not report:
        return "\n".join([*lines, "  No supported agents found."])
    for key, agent in report.items():
        lines += _agent_lines(key, agent, platform)
    agents = report.values()
    drifting = any(not a.platform_verified or (a.listed and a.unknown) for a in agents)
    blocked = any(a.unreadable for a in agents)
    if drifting:
        lines += _DRIFT
    elif not blocked:
        lines.append("Everything on disk is accounted for by an adapter.")
    lines += _DECLINING if any(a.declined for a in agents) else ()
    lines += _BLOCKED if blocked else ()
    return "\n".join(lines)


def _agent_lines(key: str, agent: Agent, platform: str) -> list[str]:
    lines = [f"  {printable(agent.name)}  ({printable(key)})",
             f"    directory        : {printable(agent.root)}",
             f"    verified against : {printable(agent.verified_against)}",
             f"    platform         : {platform}, verified" if agent.platform_verified else
             f"    platform         : {platform} - NOT verified "
             f"(adapter covers {', '.join(agent.platforms)})"]
    if agent.unreadable:
        lines.append(f"    unreadable       : {printable(agent.unreadable)}")
    if agent.listed:
        lines += ([f"    unrecognised     : {len(agent.unknown)} entries",
                   *(_PAD + printable(n) for n in agent.unknown)] if agent.unknown
                  else ["    unrecognised     : none"])
    if agent.declined:
        lines += [f"    left behind      : {len(agent.declined)} development artifact(s)",
                  *(_PAD + printable(p) for p in agent.declined)]
    return [*lines, ""]
