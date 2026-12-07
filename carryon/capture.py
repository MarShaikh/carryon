"""`carryon capture`: a Setup written in the clear to a directory, and the report every Setup
leg prints.

The same Setup a push seals - the same Adapters, excludes applied and handpicked paths added
(ADR-0008) - so a capture never describes a Setup different from the one in the Archive.
"""

import io
import tarfile
from pathlib import Path
from typing import Final

from carryon import fs, restore, setup
from carryon import manifest as mf
from carryon.model import HISTORY, SETUP_CATEGORIES
from carryon.text import counted, printable

NOT_ENCRYPTED: Final = "This Setup is not encrypted - keep it somewhere private."


def summary(state: str, c: setup.Collected, secrets: str, *, verbose: bool,
            extra: tuple[str, ...] | list[str] = ()) -> list[str]:
    names = ", ".join(agent.name for agent in c.manifest.agents.values())
    lines = [f"Setup: {state} ({printable(names) or 'nothing set up here'})"]
    lines += [line for line in c.log if line] if verbose else []
    lines += [f"  not carried: {printable(rel)} - {printable(why)}" for rel, why in c.skipped]
    lines += extra
    items = [(agent, item) for agent in c.manifest.agents.values() for item in agent.items]
    lines += [f"  not carried: {printable(item.src)}/{printable(name)} - a link managed "
              f"elsewhere ({printable(target)})"
              for _, item in items for name, target in sorted(item.external)]
    lines += [f"  left out: {printable(rel)} (development files)" for rel in c.declined]
    lines += [f"  {printable(agent.name)}: {counted(len(agent.layout_drift), 'expected path')} "
              "missing - run `carryon doctor`"
              for agent in c.manifest.agents.values() if agent.layout_drift]
    if c.findings:
        lines.append(f"  possible secrets in {counted(len(c.findings), 'file')}, {secrets}:")
        lines += [f"    {printable(label)} ({', '.join(hits)})" for label, hits in c.findings]
    return lines


def _written(c: setup.Collected) -> dict[str, bytes]:
    return {**c.files, "MANIFEST.json": mf.dumps(c.manifest),
            "RESTORE.md": restore.build_restore(c.manifest).encode()}


def _packed(out: Path, c: setup.Collected) -> bytes:
    """The capture as a .tar.gz with `out`'s name at its root, each file at its source's mode."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
        for rel, data in _written(c).items():
            info = tarfile.TarInfo(f"{out.name}/{rel}")
            info.size = len(data)
            info.mode = _mode(c.sources.get(rel))
            tar.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def _mode(source: Path | None) -> int:
    """The mode a captured file is packed at: its source's, or an ordinary file's."""
    try:
        return source.stat().st_mode & 0o777 if source is not None else 0o644
    except OSError:
        return 0o644


def _write_out(out: Path, home: Path, c: setup.Collected) -> int:
    """Write the capture under `out`; a file it cannot write is named by its home path."""
    try:
        out.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise SystemExit(f"--out {out}: carryon cannot capture into that ({fs.why_failed(exc)}) "
                         "- it needs a directory it can make or write in, and something else "
                         "is standing at that name") from exc
    written = 0
    for rel, data in _written(c).items():
        source = c.sources.get(rel)
        why = fs.write_owned(out / rel, data, out, mode=source)
        if why is not None:
            named = source.relative_to(home).as_posix() if source and source.is_relative_to(
                home) else rel
            c.skipped.append((named, why))
        written += why is None and rel in c.files
    return written


def run(out: Path, archive: Path | None, home: Path, choice: setup.Choice, *,
        apply: bool) -> int:
    """Capture into `out`, and pack it into `archive` when one is named."""
    if HISTORY in choice.categories:
        raise SystemExit("history is pushed, not captured - use carryon push")
    where = printable(str(out))
    print(f"Capturing into {where}\n" if apply else f"Dry run: would capture into {where}\n")
    c = setup.collect(home, choice.adapters, choice.categories or SETUP_CATEGORIES,
                      choice.agents)
    if not isinstance(c, setup.Collected):
        print("\n".join(setup.refusal_lines(c, "captured")))
        return 2 if apply else 1
    written = _write_out(out, home, c) if apply else 0
    print("\n".join(summary("captured" if apply else "to capture", c, "not encrypted",
                            verbose=choice.verbose)))
    if not apply:
        print("\nDry run - add --apply to write it")
        return 0
    print(f"\nWrote {counted(written, 'file')} to {where} - follow its RESTORE.md on the new "
          "machine")
    if archive is not None:
        why = fs.write_owned(archive, _packed(out, c), archive.parent)
        if why is not None:
            raise SystemExit(f"{archive}: {why}")
        print(f"Packed {where} into {printable(str(archive))} "
              f"({archive.stat().st_size / 1024:.0f}K)")
    print(NOT_ENCRYPTED)
    return 0
