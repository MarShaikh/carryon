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

from __future__ import annotations

import os
import pathlib

from . import config, discovery, fs, history, rekey, state
from .text import printable
from .history import rel_to_home as _rel_to_home


def _effective(cfg, home):
    # Imported here: sync imports a great deal, and resolve needs one helper.
    from .sync import _effective_adapters
    return _effective_adapters(cfg, home)


def _filed(home, residue, rel) -> pathlib.Path:
    return _conflicts(home, residue) / rel


def _conflicts(home, residue) -> pathlib.Path:
    return history.conflict_dir("projects", residue.key, pathlib.Path(residue.project_dir), home)


def _identity(path):
    """(device, inode) of the file a path names, or None. Identity rather
    than spelling, because a path typed from inside a project can reach the
    same file by '..', a relative step, or a linked directory such as macOS's
    /var -> /private/var, and every one of those must name it."""
    try:
        info = os.stat(str(path))
    except (OSError, ValueError):
        return None
    return info.st_dev, info.st_ino


def _find(path, residues, sessions, home):
    """(residue, member) for the memory file at `path`, or a refusal,
    matched by file identity (see _identity)."""
    target = pathlib.Path(path).expanduser()
    wanted = _identity(target)
    for residue in residues if wanted else ():
        root = home / residue.project_dir
        for rel in residue.files:
            if _identity(root / rel) == wanted:
                return residue, rel
    for session in sessions if wanted else ():
        root = home / session.project_dir
        if any(_identity(root / rel) == wanted for rel in session.files):
            raise SystemExit(
                f"refusing to resolve {printable(str(target))}: it belongs to "
                f"Session {printable(session.key)}, and only per-project "
                "memory can be resolved. A divergent Transcript stays filed "
                "under ~/.carryon/conflicts/<uuid>/.")
    raise SystemExit(
        f"refusing to resolve {printable(str(target))}: it is not a "
        "per-project memory file carryon carries, so nothing is filed for it")


def _plan(path, found, home, seen: state.State):
    """(local, filed, project conflicts dir, cwd, member, Base) for one
    path, or a refusal. Every path is planned before anything changes, so
    one bad path leaves all of them as they were.

    The Base is the hash pull recorded for the copy it filed: the canonical
    bytes it compared, which the expanded file cannot always reproduce (a
    `--map` pull, for one). A conflict filed before that record existed
    falls back to re-canonicalising the filed file; if that comes out
    different, the next run just files a fresh conflict.
    """
    residues = [r for r in found.of("projects") if r.key]
    residue, rel = _find(path, residues, found.of("sessions"), home)
    local = home / residue.project_dir / rel
    filed = _filed(home, residue, rel)
    state = fs.read_state_bytes(filed)
    if state is None:
        raise SystemExit(
            f"refusing to resolve ~/{printable(_rel_to_home(local, home))}: "
            "nothing is filed for it under ~/.carryon/conflicts/, so there "
            "is no Archive copy to have merged. `carryon resolve` lists what "
            "is filed.")
    if isinstance(state, fs.Refused):
        raise SystemExit(f"refusing to resolve "
                         f"~/{printable(_rel_to_home(local, home))}: the filed "
                         f"copy at {printable(str(filed))} will not read - "
                         f"{state.why}")
    cwd = residue.key
    base = seen.filed.get(cwd, {}).get(rel)
    if base is None:
        canon = rekey.canonical(rel, state, home)
        base = history.digest(canon)
    return (local, filed,
            _conflicts(home, residue),
            cwd, rel, base)


def _prune(directory: pathlib.Path, stop: pathlib.Path) -> None:
    """Remove the directories a resolve emptied, up to and including the
    project's own conflicts directory."""
    while directory != stop.parent and directory.is_dir():
        try:
            directory.rmdir()
        except OSError:
            return
        directory = directory.parent


def filed_memory(found, home) -> list:
    """(residue, member, filed path) for every memory file a pull filed and
    nobody has resolved yet. `carryon status` counts the same list, so the
    two can never disagree about what is waiting."""
    pending = []
    for residue in (r for r in found.of("projects") if r.key):
        for rel in residue.files:
            filed = _filed(home, residue, rel)
            if filed.is_file():
                pending.append((residue, rel, filed))
    return pending


def _list(found, home) -> int:
    pending = [(home / residue.project_dir / rel, filed)
               for residue, rel, filed in filed_memory(found, home)]
    if not pending:
        print("Nothing is filed: no per-project memory file is waiting to "
              "be resolved.")
        return 0
    print(f"{len(pending)} memory file(s) diverged and are filed. Merge the "
          "Archive's copy into each local copy, then run "
          "`carryon resolve <path> --apply`:")
    for local, filed in pending:
        print(f"  filed    ~/{printable(_rel_to_home(local, home))}  <- "
              f"{printable(str(filed))}")
    return 0


def run(args, home) -> int:
    home = pathlib.Path(home)
    apply = bool(getattr(args, "apply", False))
    cfg = config.load(home)
    if not cfg.destination:
        raise SystemExit(
            "no Destination configured - run `carryon init --dest SPEC` first")
    found = discovery.discover(home, list(_effective(cfg, home).values()))
    paths = getattr(args, "paths", None) or []
    if not paths:
        return _list(found, home)
    seen = state.load(home, cfg.destination)
    plans, planned = [], set()
    for path in paths:
        plan = _plan(path, found, home, seen)
        if plan[1] not in planned:   # two spellings of one file resolve once
            planned.add(plan[1])
            plans.append(plan)
    for local, filed, stop, cwd, rel, base in plans:
        print(f"  resolve  ~/{printable(_rel_to_home(local, home))} - the "
              f"filed copy becomes its Base, and {printable(str(filed))} "
              "is removed")
        if not apply:
            continue
        seen.bases.setdefault(cwd, {})[rel] = base
        _ = seen.filed.get(cwd, {}).pop(rel, None)
        if not seen.filed.get(cwd, True):
            del seen.filed[cwd]
        if not state.save(seen):
            # The Base IS the resolution. Without it the filed copy is the
            # only record of what was merged, so it stays, and the user is
            # not told the next push carries anything.
            raise SystemExit(
                f"could not record the Base for "
                f"~/{printable(_rel_to_home(local, home))} (said above), so "
                f"nothing was resolved and {printable(str(filed))} is still "
                "filed. Fix ~/.carryon/state.json and run this again.")
        filed.unlink()
        _prune(filed.parent, stop)
    if apply:
        print(f"\n{len(plans)} resolved. The next `carryon push --apply` "
              "carries the merge.")
    else:
        print("\nDry run. Re-run with --apply to resolve.")
    return 0
