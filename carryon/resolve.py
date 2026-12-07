"""`carryon resolve` - end a filed divergence in per-project memory.

ADR-0002, amendment of 2026-10-17. A pull that finds a memory file changed on
both sides keeps the local copy and files the Archive's under
~/.carryon/conflicts/<project>/. Until then nothing ever ended that state: the
next push compared against the same stored copy and skipped again. Resolving
is the user saying "my copy now includes theirs", and in three-way terms that
means "theirs is my Base". So the filed copy's canonical hash becomes that
file's Base, the filed copy goes, and the next push carries the merge.

The one non-obvious thing: it is deliberately something the user does, with
the path named. A filed copy that has merely gone missing is never taken as
resolved, because an accidental `rm -rf ~/.carryon/conflicts` would then read
as a merge of everything, and the next push would undo another machine's
edits. And if the Archive has moved again since the conflict was filed, the
Base is stale and the next run files a fresh conflict - so a wrong resolve
costs a second merge, never an overwrite.

Touches no Destination and needs no key: everything it reads is on this
machine.
"""

import argparse
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from carryon import config, discovery, fs, history, rekey
from carryon import state as states
from carryon.commands import common
from carryon.history import rel_to_home
from carryon.text import printable


@dataclass(frozen=True)
class Filed:
    """A memory file a pull filed and nobody has resolved yet."""

    tree: discovery.Tree
    rel: str
    path: Path  # the Archive's copy, under ~/.carryon/conflicts/


@dataclass(frozen=True)
class _Plan:
    local: Path
    filed: Path
    stop: Path  # the project's own conflicts directory: the last one a resolve prunes
    cwd: str
    rel: str
    base: str  # the filed copy's canonical hash, which becomes the file's Base


def _conflicts(home: Path, tree: discovery.Tree) -> Path:
    return history.conflict_dir("projects", tree.key, Path(tree.project_dir), home)


def _shown(path: Path, home: Path) -> str:
    return f"~/{printable(rel_to_home(path, home))}"


def _identity(path: Path) -> tuple[int, int] | None:
    """(device, inode) of the file a path names, or None. Identity rather than spelling: a
    path typed from inside a project reaches the same file by '..', a relative step or a
    linked directory such as macOS's /var -> /private/var, and every one must name it."""
    try:
        info = path.stat()
    except (OSError, ValueError):
        return None
    return info.st_dev, info.st_ino


def _find(path: str, found: discovery.Found, home: Path) -> tuple[discovery.Tree, str]:
    """(project, member) for the memory file at `path`, matched by identity, or a refusal."""
    target = Path(path).expanduser()
    wanted = _identity(target)
    if wanted is not None:
        for tree in (t for t in found.of("projects") if t.key):
            for rel in tree.files:
                if _identity(home / tree.project_dir / rel) == wanted:
                    return tree, rel
        for session in found.of("sessions"):
            if any(_identity(home / session.project_dir / rel) == wanted
                   for rel in session.files):
                raise SystemExit(
                    f"refusing to resolve {printable(str(target))}: it belongs to Session "
                    f"{printable(session.key)}, and only per-project memory can be resolved. A "
                    "divergent Transcript stays filed under ~/.carryon/conflicts/<uuid>/.")
    raise SystemExit(f"refusing to resolve {printable(str(target))}: it is not a per-project "
                     "memory file carryon carries, so nothing is filed for it")


def _plan(path: str, found: discovery.Found, home: Path, seen: states.State) -> _Plan:
    """One path's plan, or a refusal. Every path is planned before anything changes, so one bad
    path leaves all of them as they were.

    The Base is the hash pull recorded for the copy it filed: the canonical bytes it compared,
    which the expanded file cannot always reproduce (a `--map` pull, for one). A conflict filed
    before that record existed falls back to re-canonicalising the filed file; if that comes out
    different, the next run just files a fresh conflict.
    """
    tree, rel = _find(path, found, home)
    local, stop = home / tree.project_dir / rel, _conflicts(home, tree)
    filed = stop / rel
    held = fs.read_state_bytes(filed)
    if held is None:
        raise SystemExit(f"refusing to resolve {_shown(local, home)}: nothing is filed for it "
                         "under ~/.carryon/conflicts/, so there is no Archive copy to have "
                         "merged. `carryon resolve` lists what is filed.")
    if isinstance(held, fs.Refused):
        raise SystemExit(f"refusing to resolve {_shown(local, home)}: the filed copy at "
                         f"{printable(str(filed))} will not read - {held.why}")
    base = (seen.filed.get(tree.key, {}).get(rel)
            or history.digest(rekey.canonical(rel, held, home)))
    return _Plan(local, filed, stop, tree.key, rel, base)


def _prune(directory: Path, stop: Path) -> None:
    """Remove the directories a resolve emptied, up to and including `stop`."""
    while directory != stop.parent and directory.is_dir():
        try:
            directory.rmdir()
        except OSError:
            return
        directory = directory.parent


def filed_memory(found: discovery.Found, home: Path) -> list[Filed]:
    """Every memory file a pull filed and nobody has resolved. `carryon status` counts the same
    list, so the two can never disagree about what is waiting."""
    return [Filed(tree, rel, _conflicts(home, tree) / rel)
            for tree in found.of("projects") if tree.key
            for rel in tree.files if (_conflicts(home, tree) / rel).is_file()]


def _list(found: discovery.Found, home: Path) -> int:
    pending = filed_memory(found, home)
    if not pending:
        print("Nothing is filed: no per-project memory file is waiting to be resolved.")
        return 0
    print(f"{len(pending)} memory file(s) diverged and are filed. Merge the Archive's copy "
          "into each local copy, then run `carryon resolve <path> --apply`:")
    for f in pending:
        local = home / f.tree.project_dir / f.rel
        print(f"  filed    {_shown(local, home)}  <- {printable(str(f.path))}")
    return 0


def run(args: argparse.Namespace, home: Path) -> int:
    home, apply = Path(home), common.flag(args, "apply")
    cfg = config.load(home)
    if not cfg.destination:
        raise SystemExit("no Destination configured - run `carryon init --dest SPEC` first")
    found = discovery.discover(home, list(common.effective_adapters(cfg, home).values()))
    paths = common.texts(args, "paths")
    if not paths:
        return _list(found, home)
    seen = states.load(home, cfg.destination)
    plans = _unique(_plan(path, found, home, seen) for path in paths)
    for plan in plans:
        print(f"  resolve  {_shown(plan.local, home)} - the filed copy becomes its Base, and "
              f"{printable(str(plan.filed))} is removed")
        if apply:
            _resolve(plan, seen, home)
    print(f"\n{len(plans)} resolved. The next `carryon push --apply` carries the merge."
          if apply else "\nDry run. Re-run with --apply to resolve.")
    return 0


def _unique(plans: Iterable[_Plan]) -> list[_Plan]:
    """Two spellings of one file resolve once."""
    first: dict[Path, _Plan] = {}
    for plan in plans:
        _ = first.setdefault(plan.filed, plan)
    return list(first.values())


def _resolve(plan: _Plan, seen: states.State, home: Path) -> None:
    seen.bases.setdefault(plan.cwd, {})[plan.rel] = plan.base
    _ = seen.filed.get(plan.cwd, {}).pop(plan.rel, None)
    if not seen.filed.get(plan.cwd, True):
        del seen.filed[plan.cwd]
    if not states.save(seen):
        # The Base IS the resolution. Without it the filed copy is the only record of what was
        # merged, so it stays, and the user is not told the next push carries anything.
        raise SystemExit(f"could not record the Base for {_shown(plan.local, home)} (said "
                         f"above), so nothing was resolved and {printable(str(plan.filed))} is "
                         "still filed. Fix ~/.carryon/state.json and run this again.")
    plan.filed.unlink()
    _prune(plan.filed.parent, plan.stop)
