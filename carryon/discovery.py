"""The History on this machine, as Trees: every Session, and every project's memory.

A Session and a project's memory are the same thing to carryon - a set of files under one
directory, keyed in the Index - so both are a `Tree` (docs/simplify-plan.md, abstraction 1).
Two on-disk layouts are read:

    claude-projects  <src>/<project>/<uuid>.jsonl and <uuid>/..., one Session each; whatever
                     else the project directory holds is its memory, one more Tree
    codex-rollouts   <src>/**/rollout-*-<uuid>.jsonl, a Session each

A Transcript is any name ending in '.jsonl', on every Python (#50: 3.14 stopped calling
'...jsonl' a suffix). Discovery reads directories and the first `cwd` a Transcript records.
What it could not look at, would not carry, or could not name in an Archive is returned to be
reported, never dropped.
"""

import errno
import json
import re
import stat
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from carryon import archive, config, rekey
from carryon.model import Adapter, Chats, is_object

Kind = Literal["sessions", "projects"]  # the Index catalogue a Tree lives in
_Entry = Literal["dir", "file", "other", ""]
_NOTHING_THERE = (errno.ENOENT, errno.ENOTDIR, errno.ELOOP)
_TRANSCRIPT = ".jsonl"
_ROLLOUT_UUID = re.compile(r"rollout-.*-([0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12})"
                           r"\.jsonl$")


@dataclass(frozen=True)
class Tree:
    kind: Kind
    key: str              # a Session's uuid; a project's canonical cwd, "" when none was recorded
    agent: str
    project_dir: str      # home-relative: the files are under it
    cwd: str | None       # the working directory the Transcript records, as this machine spells it
    files: tuple[str, ...]
    main: str = ""        # a Session's main Transcript, under project_dir

    @property
    def label(self) -> str:
        return f"{self.key} ({self.agent})" if self.kind == "sessions" else self.key


@dataclass(frozen=True)
class Found:
    trees: tuple[Tree, ...]
    missing_cwd: tuple[str, ...]                # home-relative paths with no recorded cwd
    withheld: tuple[str, ...]                   # paths the guard keeps out of an Archive
    unreadable: tuple[tuple[str, str], ...]     # (home-relative path, why)
    unnamable: tuple[tuple[str, str], ...]      # (home-relative path, why no Archive key fits)

    def of(self, kind: Kind) -> tuple[Tree, ...]:
        return tuple(tree for tree in self.trees if tree.kind == kind)


def _why(exc: Exception) -> str:
    return (exc.strerror if isinstance(exc, OSError) else None) or str(exc)


def transcript_uuid(name: str) -> str | None:
    """The uuid a Transcript's file name carries, or None when it is not one."""
    return name[:-len(_TRANSCRIPT)] if name.endswith(_TRANSCRIPT) and name != _TRANSCRIPT else None


def recorded_cwd(path: Path) -> str | OSError | None:
    """The first `cwd` (or `payload.cwd`) a Transcript records that this machine can spell."""
    try:
        with path.open(encoding="utf-8", errors="replace") as handle:
            for line in handle:
                try:
                    record: object = json.loads(line)
                except (ValueError, RecursionError):
                    continue
                cwd = _cwd_in(record)
                if cwd is not None:
                    return cwd
    except OSError as exc:
        return exc
    return None


def _cwd_in(record: object) -> str | None:
    if not is_object(record):
        return None
    payload = record.get("payload")
    for value in (record.get("cwd"), payload.get("cwd") if is_object(payload) else None):
        if isinstance(value, str) and value and _spellable(value):
            return value
    return None


def _spellable(value: str) -> bool:
    try:
        _ = value.encode()
    except UnicodeEncodeError:
        return False
    return True


class _Walk:
    """One discovery: the home it walks and everything it has to report."""

    def __init__(self, home: Path) -> None:
        super().__init__()
        self.home = home
        self.identities = config.state_identities(home)
        self.trees: list[Tree] = []
        self.missing: list[str] = []
        self.withheld: set[str] = set()
        self.unreadable: set[tuple[str, str]] = set()

    def entry(self, path: Path, rel: str) -> _Entry:
        try:
            info = path.stat()
        except (OSError, ValueError) as exc:
            if getattr(exc, "errno", None) not in _NOTHING_THERE:
                self.unreadable.add((rel, f"this machine would not look at it ({_why(exc)})"))
            return ""
        if stat.S_ISDIR(info.st_mode):
            return "dir"
        return "file" if stat.S_ISREG(info.st_mode) else "other"

    def listing(self, path: Path, rel: str) -> list[Path]:
        try:
            return sorted(path.iterdir())
        except OSError as exc:
            self.unreadable.add((rel, f"this machine would not list it ({_why(exc)})"))
            return []

    def carried(self, path: Path) -> bool:
        return (config.carry_refusal(path, self.home, self.identities) is None
                or self.withhold(path))

    def leads_somewhere_carried(self, directory: Path) -> bool:
        """A directory is walked through, links and all, so it is asked where it leads: never out
        of $HOME, never into ~/.carryon. It holds no content of its own to be the key."""
        try:
            outside = directory.is_symlink() and not config.stays_under_home(directory, self.home)
        except OSError:
            outside = True
        return ((not outside and not config.lands_in_state(directory, self.home))
                or self.withhold(directory))

    def withhold(self, path: Path) -> bool:
        """Record `path` as kept out of the Archive; always False, so a check can end in it."""
        try:
            self.withheld.add(path.relative_to(self.home).as_posix())
        except ValueError:
            self.withheld.add(str(path))
        return False

    def files_under(self, root: Path, rel: str) -> list[str]:
        """Every file below `root`. A directory is asked the carry rule before it is walked:
        a linked one is walked through, and must not lead out of $HOME or into ~/.carryon."""
        if not self.leads_somewhere_carried(root):
            return []
        try:
            paths = sorted(root.rglob("*"))
        except OSError as exc:
            self.unreadable.add((rel, f"this machine would not list it ({_why(exc)})"))
            return []
        return [p.relative_to(root).as_posix() for p in paths
                if self.entry(p, f"{rel}/{p.relative_to(root).as_posix()}") == "file"
                and self.carried(p)]

    def cwd_of(self, path: Path, rel: str) -> str | None:
        cwd = recorded_cwd(path)
        if isinstance(cwd, OSError):
            self.unreadable.add((rel, f"this machine would not read it ({_why(cwd)})"))
            cwd = None
        if cwd is None:
            self.missing.append(rel)
        return cwd


def _claude_project(walk: _Walk, agent: str, project: Path, pdir: str) -> None:
    entries: dict[str, tuple[Path, _Entry]] = {
        e.name: (e, walk.entry(e, f"{pdir}/{e.name}")) for e in walk.listing(project, pdir)}
    sessions = {uuid: path for name, (path, kind) in entries.items()
                if kind == "file" and (uuid := transcript_uuid(name)) is not None
                and walk.carried(path)}
    project_cwd: str | None = None
    for uuid, main in sessions.items():
        files = [main.name]
        if entries.get(uuid, (main, ""))[1] == "dir":
            files += [f"{uuid}/{rel}" for rel in walk.files_under(project / uuid, f"{pdir}/{uuid}")]
        cwd = walk.cwd_of(main, f"{pdir}/{main.name}")
        project_cwd = project_cwd or cwd
        walk.trees.append(Tree("sessions", uuid, agent, pdir, cwd, tuple(sorted(files)), main.name))
    memory = _memory(walk, entries, set(sessions), pdir)
    if not memory:
        return
    if project_cwd is None:
        walk.missing.append(pdir)
    key = rekey.canon_path(project_cwd, walk.home) if project_cwd else ""
    walk.trees.append(Tree("projects", key, agent, pdir, project_cwd, tuple(sorted(memory))))


def _memory(walk: _Walk, entries: dict[str, tuple[Path, _Entry]], sessions: set[str],
            pdir: str) -> list[str]:
    """Everything in a project directory that is not one of its Sessions: its memory."""
    memory: list[str] = []
    for name, (path, kind) in entries.items():
        if (kind == "file" and transcript_uuid(name) is not None) or (
                kind == "dir" and name in sessions):
            continue
        if kind == "file" and walk.carried(path):
            memory.append(name)
        elif kind == "dir":
            memory += [f"{name}/{rel}" for rel in walk.files_under(path, f"{pdir}/{name}")]
    return memory


def _claude_projects(walk: _Walk, agent: str, src: str) -> None:
    root = walk.home / src
    if walk.entry(root, src) != "dir":
        return
    for project in walk.listing(root, src):
        pdir = f"{src}/{project.name}"
        if walk.entry(project, pdir) == "dir" and walk.leads_somewhere_carried(project):
            _claude_project(walk, agent, project, pdir)


def _codex_rollouts(walk: _Walk, agent: str, src: str) -> None:
    root = walk.home / src
    if walk.entry(root, src) != "dir":
        return
    try:
        found = sorted(root.rglob("rollout-*" + _TRANSCRIPT))
    except OSError as exc:
        walk.unreadable.add((src, f"this machine would not list it ({_why(exc)})"))
        return
    for path in found:
        rel = path.relative_to(root).as_posix()
        if walk.entry(path, f"{src}/{rel}") != "file" or not walk.carried(path):
            continue
        match = _ROLLOUT_UUID.search(path.name)
        uuid = match.group(1) if match else path.name[:-len(_TRANSCRIPT)]
        cwd = walk.cwd_of(path, f"{src}/{rel}")
        walk.trees.append(Tree("sessions", uuid, agent, src, cwd, (rel,), rel))


def _unnamable(tree: Tree) -> tuple[str, str] | None:
    """Why no Archive key fits this Tree, as a report line; None when one does."""
    if not tree.key:
        return None  # a project with no cwd is named as missing one instead
    why = archive.key_refusal(tree.kind, tree.key)
    if why is None:
        return None
    if tree.kind == "sessions":
        return (f"{tree.project_dir}/{tree.main}",
                f"its name in the Archive would be {tree.key!r}, and that is {why}")
    return (tree.project_dir,
            f"the project it belongs to would be keyed by {tree.cwd!r}, and that is {why}")


def discover(home: Path, adapters: Iterable[Adapter]) -> Found:
    walk = _Walk(Path(home))
    for adapter in adapters:
        for item in adapter.items:
            if isinstance(item, Chats):
                layout = _claude_projects if item.layout == "claude-projects" else _codex_rollouts
                layout(walk, adapter.key, item.src)
    trees: list[Tree] = []
    unnamable: set[tuple[str, str]] = set()
    for tree in walk.trees:
        why = _unnamable(tree)
        if why is None:
            trees.append(tree)
        else:
            unnamable.add(why)
    return Found(tuple(trees), tuple(walk.missing), tuple(sorted(walk.withheld)),
                 tuple(sorted(walk.unreadable)), tuple(sorted(unnamable)))
