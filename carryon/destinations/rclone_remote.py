"""A Destination that is an rclone remote, 'remote:path', through the user's own rclone config.

An exit code is the remote's word, not evidence: only exit 3 (directory not found) means
absent, anything else asks the listing; every write is read back and compared, and every
delete is checked, because `dry_run` or a filter rule in the user's config makes rclone exit 0
having moved nothing. An object store lets a key be an object and a prefix at once, and `cat`
on a prefix concatenates, so such a key is refused by name. Output is decoded with
surrogateescape: object names are the remote's bytes.
"""

import builtins
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

from carryon.text import printable

from .base import Key, parse_key, report_skipped, usable_keys

DIR_NOT_FOUND = 3
NO_RCLONE = ("rclone not found on PATH - install it (https://rclone.org) or choose a directory "
             "or git Destination")
_AMBIGUOUS = ("remote has both an object and a directory/prefix at this key; remove the extra "
              "prefix or use a dedicated Destination")


def _decoded(raw: bytes) -> str:
    return raw.decode("utf-8", "surrogateescape")


def _tail(stderr: bytes, lines: int = 3) -> str:
    return "\n".join(printable(line) for line in _decoded(stderr).strip().splitlines()[-lines:])


class RcloneDestination:
    def __init__(self, target: str) -> None:
        super().__init__()
        self.target = target  # 'remote:path', exactly as rclone spells it
        rclone = shutil.which("rclone")
        if not rclone:
            raise SystemExit(NO_RCLONE)
        self._rclone = rclone

    def describe(self) -> str:
        return f"rclone remote {self.target}"

    def _under(self, rel: str) -> str:
        if not rel:
            return self.target
        return f"{self.target}{'' if self.target.endswith(':') else '/'}{rel}"

    def _run(self, *args: str) -> subprocess.CompletedProcess[bytes]:
        return subprocess.run([self._rclone, *args], capture_output=True, check=False)

    def _names(self, rel: str, *, recursive: bool = False,
               dirs: bool = False) -> builtins.list[str] | str:
        """The names lsf gives under `rel`, or why the remote would not list."""
        args = ["lsf", "--dirs-only" if dirs else "--files-only", *(["-R"] if recursive else [])]
        result = self._run(*args, self._under(rel))
        if result.returncode == DIR_NOT_FOUND:
            return []
        if result.returncode != 0:
            return _tail(result.stderr) or f"exit {result.returncode}"
        return [line.rstrip("/") for line in _decoded(result.stdout).splitlines() if line]

    def _listed(self, key: str, *, as_prefix: bool = False) -> bool | str:
        """Whether the remote lists `key` as an object (or as a prefix), or why it will not say."""
        parent, _, leaf = key.rpartition("/")
        names = self._names(parent, dirs=as_prefix)
        return names if isinstance(names, str) else leaf in names

    def _unreachable(self, what: str, why: str) -> SystemExit:
        return SystemExit(
            f"{self.describe()}: failed to {what} ({why}). Check the remote with "
            f"`rclone lsf {self.target}` and try again.")

    def _not_stored(self, key: str, what: str) -> SystemExit:
        return SystemExit(
            f"{self.describe()}: upload of {key} reported success, but {what} (check for "
            "`dry_run` or filter rules in rclone config). Push stopped; fix the remote and "
            "re-run `carryon push --apply`.")

    def missing_container(self, key: str) -> str | None:
        """Why the first path component (a bucket, on an object store) is not there, or None."""
        remote, _, path = self.target.partition(":")
        first = next(part for part in f"{path}/{key}".split("/") if part)
        result = self._run("lsf", f"{remote}:{first}")
        if result.returncode == 0:
            return None
        if result.returncode != DIR_NOT_FOUND:
            return (f"cannot check whether {printable(first)!r} exists on {printable(remote)}: "
                    + (_tail(result.stderr, 1) or "no reason given"))
        return (f"{printable(remote)}:{printable(first)} does not exist. Create it with "
                f"`rclone mkdir {printable(remote)}:{printable(first)}` or run `carryon init` "
                "interactively to create it.")

    def read(self, key: str) -> bytes | None:
        result = self._run("cat", self._under(parse_key(key)))
        if result.returncode == 0:
            ambiguous = self._listed(key, as_prefix=True)
            if isinstance(ambiguous, str):
                raise self._unreachable(f"say what it holds at {key}", ambiguous)
            if ambiguous:
                report_skipped(self.describe(), key, _AMBIGUOUS)
                return None
            return result.stdout or None
        there = self._listed(key)
        if isinstance(there, str):
            raise self._unreachable(f"say whether it holds {key}", there)
        if there:
            report_skipped(self.describe(), key, "remote lists object but could not read it: "
                           + (_tail(result.stderr, 1) or "no reason given"))
        return None

    def write(self, key: str, data: bytes) -> None:
        remote = self._under(parse_key(key))
        fd, tmp = tempfile.mkstemp(prefix="carryon-")
        try:
            with os.fdopen(fd, "wb") as handle:
                _ = handle.write(data)
            result = self._run("copyto", tmp, remote)
            if result.returncode != 0:
                raise SystemExit(f"rclone copyto {remote} failed:\n{_tail(result.stderr)}")
        finally:
            Path(tmp).unlink(missing_ok=True)
        self._confirm_write(key, data)

    def _confirm_write(self, key: str, data: bytes) -> None:
        result = self._run("cat", self._under(key))
        if result.returncode == 0 and result.stdout == data:
            return
        if result.returncode == 0:
            if self._listed(key, as_prefix=True) is True:
                raise SystemExit(f"{self.describe()}: cannot verify write at {key} "
                                 f"({_AMBIGUOUS}).")
            raise self._not_stored(key, "read-back did not match what was uploaded")
        there = self._listed(key)
        if isinstance(there, str):
            raise self._unreachable(f"verify write of {key}", there)
        if not there:
            raise self._not_stored(key, "object is missing after upload")
        raise self._unreachable(f"read back {key} after upload",
                                _tail(result.stderr, 1) or "no reason given")

    def delete(self, key: str) -> bool:
        result = self._run("deletefile", self._under(parse_key(key)))
        said = "" if result.returncode == 0 else (_tail(result.stderr, 1)
                                                  or f"exit {result.returncode}")
        there = self._listed(key)
        if there is False:
            return True
        report_skipped(self.describe(), key,
                       f"cannot verify deletion ({there})"
                       if isinstance(there, str) else
                       f"delete failed ({said}); object is still in the Archive"
                       if said else
                       "remote reported delete succeeded, but object is still present "
                       "(check rclone `dry_run` or filter rules)")
        return False

    def list(self, prefix: str = "") -> builtins.list[Key]:
        names = self._names("", recursive=True)
        if isinstance(names, str):
            raise self._unreachable("list what it holds", names)
        return usable_keys(names, self.describe(), prefix)
