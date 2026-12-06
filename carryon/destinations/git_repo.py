"""A git Destination: a clone under ~/.carryon/git/<slug>, walked as a directory Destination.

Every verb fetches first and resets to the remote head, so what is read is what the remote
holds. A write or delete is then committed and pushed, and checked against the commit:
git's add, commit and push each have ways to exit 0 and move nothing.
"""

import builtins
import hashlib
import os
import shutil
import stat
import subprocess
from pathlib import Path

from carryon import fs
from carryon.text import printable

from .base import Key, parse_key, report_skipped
from .directory import DirectoryDestination

AUTHOR = "carryon"
AUTHOR_EMAIL = "carryon@localhost"
# Pinned on every sync: a Destination does not decide what a checkout lays down.
CLONE_ATTRIBUTES = ("# written by carryon on every sync: a Destination does not get to decide\n"
                    "# what a checkout of an Archive object lays down.\n"
                    "* -text -eol -crlf -filter -ident -working-tree-encoding\n")
REMOTE_PREFIX = "refs/remotes/origin/"
_LS_TREE_FIELDS = 3  # "<mode> <type> <object>\t<path>"
PROBE_SKIPPED = ("every write to a git repository is a commit that stays in its history for "
                 "good, so the probe would leave junk there; a git push either lands or "
                 "refuses by name, and the first `carryon push` is the write test")


def git_env() -> dict[str, str]:
    return {**os.environ, "GIT_TERMINAL_PROMPT": "0"}


def _object_ids(data: bytes) -> frozenset[str]:
    """The blob ids git would give `data`, under either hash a repository may use."""
    blob = b"blob " + str(len(data)).encode() + b"\0" + data
    return frozenset((hashlib.sha1(blob, usedforsecurity=False).hexdigest(),
                      hashlib.sha256(blob).hexdigest()))


def _tail(stderr: str, lines: int = 5) -> str:
    return "\n".join(printable(line) for line in stderr.strip().splitlines()[-lines:])


def _git(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["git", *args], env=git_env(), capture_output=True, text=True,
                          encoding="utf-8", errors="surrogateescape", check=False)


class GitDestination:
    def __init__(self, url: str, home: Path | str | None = None) -> None:
        super().__init__()
        self.url = url
        self.home = Path(home) if home else Path.home()
        self.slug = hashlib.sha256(url.encode()).hexdigest()[:16]
        self.clone_dir = self.root = fs.state_dir(self.home) / "git" / self.slug
        self._clone = DirectoryDestination(self.clone_dir, hidden=frozenset({".git"}),
                                           label=self.describe())

    def describe(self) -> str:
        return f"git repository {self.url}"

    def _in_clone(self, *args: str) -> subprocess.CompletedProcess[str]:
        return _git("-C", str(self.clone_dir), *args)

    def _or_die(self, *args: str) -> subprocess.CompletedProcess[str]:
        result = self._in_clone(*args)
        if result.returncode != 0:
            raise SystemExit(f"git {args[0]} against {self.url} failed:\n{_tail(result.stderr)}")
        return result

    def _state(self, *parts: str, directory: bool = False) -> Path:
        path = fs.state_write_path(self.home, "git", self.slug, *parts, directory=directory)
        if isinstance(path, fs.Refused):
            raise SystemExit(f"{self.describe()}: {path.why}")
        return path

    def _cloned(self) -> bool:
        """Whether the clone exists; a .git that is not a directory points git elsewhere."""
        try:
            info = (self.clone_dir / ".git").lstat()
        except OSError:
            return False
        if stat.S_ISDIR(info.st_mode):
            return True
        raise SystemExit(
            f"{self.describe()}: {self.clone_dir / '.git'} is not a directory, and carryon's "
            "clone keeps git's own state there. A symlink or a gitfile at that name points git "
            "at another repository, so the Archive would be committed and pushed to somebody "
            "else's remote. Nothing carryon wrote put it there; move it aside.")

    def _sync(self) -> None:
        _ = self._state(directory=True)
        fresh = not self._cloned()
        if fresh:
            result = _git("clone", "--quiet", "--no-checkout", self.url, str(self.clone_dir))
            if result.returncode != 0:
                shutil.rmtree(self.clone_dir, ignore_errors=True)
                raise SystemExit(f"git clone of {self.url} failed:\n{_tail(result.stderr)}")
        try:
            fs.write_state_file(self._state(".git", "info", "attributes"), CLONE_ATTRIBUTES)
            _ = self._or_die("fetch", "--quiet", "--prune", "origin")
            head = self._remote_head()
            if head:  # an empty remote has no head to reset to
                _ = self._or_die("reset", "--hard", "--quiet", head)
                _ = self._or_die("clean", "-fdqx")
        except BaseException:
            if fresh:
                shutil.rmtree(self.clone_dir, ignore_errors=True)
            raise

    def _remote_head(self) -> str | None:
        """The branch the remote's HEAD names, else main, else master, else any."""
        refs = self._or_die("for-each-ref", "--format=%(refname)",
                            "refs/remotes/origin").stdout.split()
        branches = [ref for ref in refs if not ref.endswith("/HEAD")]
        resolved = self._in_clone("symbolic-ref", "--quiet", REMOTE_PREFIX + "HEAD")
        named = resolved.stdout.strip() if resolved.returncode == 0 else ""
        preferred = [named, REMOTE_PREFIX + "main", REMOTE_PREFIX + "master", *branches]
        return next((ref for ref in preferred if ref in branches), None)

    def _push_ref(self) -> str:
        head = self._remote_head()
        if head:
            return "refs/heads/" + head.removeprefix(REMOTE_PREFIX)
        current = self._in_clone("symbolic-ref", "--quiet", "--short", "HEAD")
        return "refs/heads/" + ((current.stdout.strip() if current.returncode == 0 else "")
                                or "main")

    def _commit_push(self, message: str) -> None:
        _ = self._or_die("add", "-A", "--force")
        if not self._or_die("status", "--porcelain").stdout.strip():
            return
        _ = self._or_die("-c", f"user.name={AUTHOR}", "-c", f"user.email={AUTHOR_EMAIL}",
                         "commit", "--quiet", "-m", message)
        _ = self._or_die("push", "--quiet", "origin", "HEAD:" + self._push_ref())

    def _committed(self) -> dict[str, str]:
        """{path: blob id} in HEAD."""
        result = self._in_clone("ls-tree", "-r", "-z", "HEAD")
        found: dict[str, str] = {}
        for record in result.stdout.split("\0") if result.returncode == 0 else []:
            meta, _, path = record.partition("\t")
            fields = meta.split()
            if len(fields) == _LS_TREE_FIELDS and path:
                found[path] = fields[2]
        return found

    def read(self, key: str) -> bytes | None:
        key = parse_key(key)  # a bad key is refused before git is asked anything
        self._sync()
        return self._clone.read(key)

    def list(self, prefix: str = "") -> builtins.list[Key]:
        self._sync()
        return self._clone.list(prefix)

    def write(self, key: str, data: bytes) -> None:
        key = parse_key(key)
        self._sync()
        self._clone.write(key, data)
        self._commit_push(f"carryon: write {key}")
        stored = self._committed().get(key)
        if stored in _object_ids(data):
            return
        what = ("is not in the commit at all" if stored is None
                else "holds something other than what was written")
        raise SystemExit(
            f"{self.describe()} took a write of {key} and the commit {what}.\n"
            "git's write is a cache, and an ignore rule, a filter or an attribute can make add, "
            "commit or push move nothing while every one of them exits 0. carryon turns those "
            "off in the clone it owns, so something outside it is deciding here. This push "
            "stopped: whatever it wrote before this object is in the Archive and the rest is "
            "not, so fix the repository and run it again - a push writes every object it means "
            "to, and repeating one is free.")

    def delete(self, key: str) -> bool:
        key = parse_key(key)
        self._sync()
        if not self._clone.delete(key):
            return False  # the clone said why; there is nothing to commit
        self._commit_push(f"carryon: delete {key}")
        if key not in self._committed():
            return True
        report_skipped(self.describe(), key, "carryon removed it and the commit still holds "
                       "it, so it is still in the Archive")
        return False
