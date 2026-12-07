"""The master key's resting place between runs.

ADR-0004 makes the recovery key the trust root; the OS keychain is only a
convenience cache of it, so that pushing twice does not mean typing the key
twice. Losing an entry here costs a re-pair or the recovery key, never the
Archive. Service 'carryon', account 'master', value hex-encoded.

One honest limitation: macOS's security(1) only takes the secret as an
argument to `add-generic-password`, so on store the key is briefly visible in
`ps`. Keeping it off argv would need security's brittle interactive shell, so
the exposure is documented rather than worked around; fetch and delete never
put it on argv. On Linux, secret-tool reads the secret on stdin, and the
fallback file involves no argv at all.

Where the key lives is decided once, at `carryon init`, and then read off the
disk: a key file that is there is this machine's key, whatever keychain is
installed beside it. A Linux server often has secret-tool and no keyring for
it to talk to, and secret-tool cannot tell that apart from a desktop's keyring
that is merely unreachable over SSH. So the file is never picked on carryon's
own guess; `init --key-file` picks it, and every run after that follows it.
"""

import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Final, Literal, TypeAlias

from carryon import crypto, fs

HOME = Path.home()
SERVICE: Final = "carryon"
ACCOUNT: Final = "master"
NOT_FOUND: Final = 44  # security(1)'s errSecItemNotFound
Backend: TypeAlias = Literal["security", "secret-tool", "file"]
Ran: TypeAlias = subprocess.CompletedProcess[str]


def _backend(platform: str | None = None) -> Backend:
    platform = platform or sys.platform
    if platform == "darwin" and shutil.which("security"):
        return "security"
    if platform.startswith("linux") and shutil.which("secret-tool"):
        return "secret-tool"
    return "file"


def _where(home: Path, platform: str | None = None) -> Backend:
    """A key file that is there is this machine's key, whatever keychain sits beside it."""
    return "file" if os.path.lexists(_fallback_path(home)) else _backend(platform)


def _fallback_path(home: Path) -> Path:
    return fs.state_dir(Path(home)) / "master.key"


def _corrupt(path: Path | None = None) -> str:
    where = f" at {path}" if path is not None else ""
    entry = "that file" if path is not None else f"the keychain entry (service {SERVICE!r})"
    return (f"the stored master key{where} is not the hex carryon wrote there - a truncated "
            "write or a synced folder's conflict copy is the usual cause. Put that file back, "
            "or pair this machine again from one that still holds the key, or remove "
            f"{entry} and run `carryon init --recover` with your recovery key.")


def _decode(text: str, path: Path | None = None) -> bytes:
    try:
        key = bytes.fromhex(text.strip())
    except ValueError:
        raise SystemExit(_corrupt(path)) from None
    if len(key) != crypto.MASTER_BYTES:
        raise SystemExit(_corrupt(path))
    return key


def _run(argv: list[str], secret_stdin: str | None = None) -> Ran:
    return subprocess.run(argv, input=secret_stdin, capture_output=True, text=True, check=False)


def store_master(key: bytes, home: Path = HOME, *, platform: str | None = None,
                 key_file: bool = False) -> None:
    """Cache the master key. On macOS the key is briefly on security(1)'s argv (see above)."""
    backend = "file" if key_file else _where(home, platform)
    if backend == "file":
        path = _fallback_path(home)
        fs.write_state_file(path, key.hex() + "\n")
        print(f"warning: no OS keychain available - master key stored at {path} (chmod 0600); "
              "guard that file", file=sys.stderr)
        return
    result = (_run(["security", "add-generic-password", "-U", "-s", SERVICE, "-a", ACCOUNT,
                    "-w", key.hex()]) if backend == "security" else
              _run(["secret-tool", "store", "--label=carryon-master", "service", SERVICE,
                    "account", ACCOUNT], secret_stdin=key.hex()))
    if result.returncode != 0:
        raise SystemExit(f"could not store the master key via {backend}: {_detail(result)}")


class KeychainFault(SystemExit):
    """A keychain that would not answer, with which one it was.

    A SystemExit, so every caller that does not ask still stops with the same sentence. `init`
    asks: on Linux the usual cause is a server with no keyring at all, and with a terminal it
    can put the `--key-file` choice to the user rather than send them off to retype the command.
    """

    def __init__(self, backend: Backend, result: Ran) -> None:
        super().__init__(_fault(backend, result))
        self.backend: Backend = backend
        self.detail: str = _detail(result)


def _detail(result: Ran) -> str:
    return (result.stderr or "").strip() or f"exit {result.returncode}"


def _fault(backend: Backend, result: Ran) -> str:
    said = (f"could not read the master key via {backend}: {_detail(result)} - this machine "
            "may still hold the key; fix the keychain rather than pairing again")
    if backend == "secret-tool":
        said += (". On a machine with no keyring, such as a server, run `carryon init "
                 "--key-file` to keep the key in ~/.carryon/master.key instead")
    return said


def fetch_master(home: Path = HOME, *, platform: str | None = None,
                 key_file: bool = False) -> bytes | None:
    """The master key, or None when this machine genuinely holds none yet.

    None is reserved for not-stored, because callers turn it into "pair this machine" - the
    wrong advice for a keychain that is merely locked, and for a key file that merely could not
    be read: `init` would mint a fresh recovery key and orphan the Archive the old one opened.
    security(1) says not-found with exit 44; secret-tool exits 1 both for not-found and for
    faults, but only a fault says why on stderr.

    `key_file` is `init --key-file` asking: the user has said this machine has no keyring, so a
    keychain that will not answer is taken at their word as holding nothing. A keychain that
    does answer is still asked, so a key already stored there is refused over rather than
    shadowed by a new file.
    """
    match _where(home, platform):
        case "security":
            return _from_keychain("security", _run(["security", "find-generic-password", "-s",
                                                    SERVICE, "-a", ACCOUNT, "-w"]),
                                  key_file=key_file)
        case "secret-tool":
            return _from_keychain("secret-tool", _run(["secret-tool", "lookup", "service",
                                                       SERVICE, "account", ACCOUNT]),
                                  key_file=key_file)
        case "file":
            return _from_file(_fallback_path(home))


def _from_keychain(backend: Backend, result: Ran, *, key_file: bool) -> bytes | None:
    if result.returncode == 0:
        return _decode(result.stdout)
    said_why = (result.returncode != NOT_FOUND if backend == "security"
                else bool((result.stderr or "").strip()))
    if not said_why or key_file:
        return None
    raise KeychainFault(backend, result)


def _from_file(path: Path) -> bytes | None:
    """The read is the guard: only 'nothing there' is None; every other failure says so."""
    state = fs.read_state_bytes(path)
    if state is None:
        return None
    if isinstance(state, fs.Refused):
        raise SystemExit(
            f"could not read the master key at {path} - {state.why}. This machine may still "
            "hold the key, so fix that file rather than pairing again or re-running `carryon "
            "init`, which would mint a new key and leave the Archive's History unopenable.")
    try:
        return _decode(state.decode("utf-8"), path)
    except UnicodeDecodeError:
        raise SystemExit(_corrupt(path)) from None


def forget_master(home: Path = HOME, *, platform: str | None = None) -> None:
    """Remove the cached key. Nothing to remove is not an error."""
    match _where(home, platform):
        case "security":
            _ = _run(["security", "delete-generic-password", "-s", SERVICE, "-a", ACCOUNT])
        case "secret-tool":
            _ = _run(["secret-tool", "clear", "service", SERVICE, "account", ACCOUNT])
        case "file":
            _fallback_path(home).unlink(missing_ok=True)
