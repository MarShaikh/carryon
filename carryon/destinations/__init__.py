"""Turning the one string a user configures into a Destination, and finding candidates for one.

git indicators win over the directory rule: '/backups/archive.git' is a bare repository to push
to, not a directory to fill with files git does not track. Detection borrows the user's
existing access; carryon stores no credential for any Destination.
"""

import os
import shutil
import subprocess
from pathlib import Path

from carryon import fs

from .base import Destination, Key, parse_key
from .directory import DirectoryDestination
from .git_repo import PROBE_SKIPPED, GitDestination, git_env
from .rclone_remote import RcloneDestination

__all__ = ["SPEC_FORMS", "Destination", "DirectoryDestination", "GitDestination", "Key",
           "RcloneDestination", "detect_candidates", "from_spec", "missing_container",
           "parse_key", "probe_skipped"]

SPEC_FORMS = ("a path ('/...', '~/...', 'dir:PATH'), a git remote ('git:URL', 'git@...', "
              "'ssh://...', '...*.git'), or 'rclone:remote:path'")
SYNCED_FOLDERS = (
    ("Library/Mobile Documents/com~apple~CloudDocs", "iCloud Drive"),
    ("Dropbox", "Dropbox"),
    ("Google Drive", "Google Drive"),
    ("OneDrive", "OneDrive"),
    ("Sync", "Sync (Syncthing)"),
)


def _directory(text: str, spec: str, home: Path) -> DirectoryDestination:
    """A relative root would mean wherever the command ran, so the Archive would follow you."""
    root = home / text[2:].lstrip("/") if text.startswith("~/") else (
        home if text == "~" else Path(text))
    if not root.is_absolute():
        raise SystemExit(
            f"cannot understand Destination spec {spec!r}: a directory Destination names one "
            "place, and that is a relative path - it means whatever directory the command is "
            "run in, so the Archive would follow you between projects. Give an absolute path "
            "('/...'), or one under this machine's home ('~/...').")
    return DirectoryDestination(root)


def from_spec(spec: str, home: Path | str | None = None) -> Destination:
    home = Path(home) if home else Path.home()
    spec = spec.strip()
    if spec.startswith("dir:"):
        return _directory(spec[4:], spec, home)
    if spec.startswith("rclone:"):
        if ":" not in spec[7:]:
            raise SystemExit(f"bad rclone spec {spec!r}: expected 'rclone:remote:path' "
                             "(see `rclone listremotes`)")
        return RcloneDestination(spec[7:])
    if spec.startswith(("git:", "git@", "ssh://")) or spec.endswith(".git"):
        return GitDestination(spec.removeprefix("git:"), home=home)
    if spec.startswith(("/", "~/")) or spec == "~":
        return _directory(spec, spec, home)
    raise SystemExit(f"cannot understand Destination spec {spec!r}: expected {SPEC_FORMS}")


def probe_skipped(dest: Destination) -> str | None:
    """Why the reachability probe (ADR-0011) is not run against `dest`, or None."""
    return PROBE_SKIPPED if isinstance(dest, GitDestination) else None


def missing_container(dest: Destination, key: str) -> str | None:
    """Why a write of `key` would create a billable container first, or None."""
    return dest.missing_container(key) if isinstance(dest, RcloneDestination) else None


def detect_candidates(home: Path | str | None = None) -> list[tuple[str, str]]:
    """(spec, label) for places an Archive could live on this machine."""
    home = Path(home) if home else Path.home()
    found = [(f"~/{rel}", label) for rel, label in SYNCED_FOLDERS
             if fs.kind_of(home / rel) == "dir"]
    git = shutil.which("git")
    if git and (_has_ssh_key(home) or _has_credential_helper(git, home)):
        found.append(("git:<url>", "a private git repository - replace <url> with yours"))
    rclone = shutil.which("rclone")
    conf = home / ".config" / "rclone" / "rclone.conf"
    if rclone and fs.kind_of(conf) == "file" and conf.stat().st_size > 0:
        found += [(f"rclone:{remote}", f"rclone remote {remote}")
                  for remote in _rclone_remotes(rclone, conf)]
    return found


def _has_ssh_key(home: Path) -> bool:
    ssh = home / ".ssh"
    return fs.kind_of(ssh) == "dir" and any(
        p.name.startswith("id_") and not p.name.endswith(".pub") for p in ssh.iterdir())


def _has_credential_helper(git: str, home: Path) -> bool:
    """Read the given home's git config, never the real one."""
    env = {**git_env(), "HOME": str(home), "GIT_CONFIG_NOSYSTEM": "1"}
    result = subprocess.run([git, "config", "--get", "credential.helper"],
                            capture_output=True, text=True, env=env, check=False)
    return result.returncode == 0 and bool(result.stdout.strip())


def _rclone_remotes(rclone: str, conf: Path) -> list[str]:
    result = subprocess.run([rclone, "listremotes"], capture_output=True, text=True,
                            env={**os.environ, "RCLONE_CONFIG": str(conf)}, check=False)
    if result.returncode != 0:
        return []
    return [line.strip() for line in result.stdout.splitlines() if line.strip()]
