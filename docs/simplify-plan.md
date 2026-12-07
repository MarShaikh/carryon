# Simplification plan

Goal: carryon 2-4x smaller, with strict types and discriminated unions, under a
lint gate that keeps it that way. The CLI (commands and flags), the on-disk
format (Archive objects, Index, config.json, state.json) and the ADR
guarantees all stay. Internals, printed wording and edge-case branches can go.

## Where it starts (main @ 01d4495)

The numbers are from before #49. That PR adds `hooks.py` (429 lines) and
`lock.py` (110 lines), and both are ADR-0019 guarantees that the rewrite
carries across (see "Kept as they are" and the module map).

| | now | target |
|---|---|---|
| `carryon/` lines | 16,653 | ≤ 4,500 |
| of which code | 7,841 | ≤ 3,500 |
| of which docstrings and comments | 7,349 | ≤ 600 |
| branch points (if/for/try/except/and/or/ternary) | 1,980 | ≤ 600 |
| worst function complexity | `pull` 77, `push` 56 | ≤ 8 |
| ruff `ALL` with the caps below | 1,287 violations | 0, no `noqa` |
| pyright strict | 5,658 errors | 0, no `type: ignore` |
| `tests/` lines | 31,217, two runners | ≤ 8,000, pytest only |

Half the package is prose. The reasoning it holds already lives in the ADRs,
so most of it goes. A module keeps a docstring of five lines or fewer, and a
comment stays only where the reason is not obvious from the code.

## Abstractions, one by one

### 1. Sessions and project memory are two engines → one `Tree`

Today a Session and a ProjectResidue each have their own discovery result,
push loop, pull loop, verdict path, skip reasons and report counters.
`sync.push` and `sync.pull` repeat everything twice. Both are a tree of files
with canonical bytes, keyed in the Index.

```python
@dataclass(frozen=True)
class Tree:
    kind: Literal["sessions", "projects"]   # the Index catalogue it lives in
    key: str                                # uuid, or canonical cwd
    agent: str
    root: Path                              # where it lies on this machine
    members: Mapping[str, bytes]            # canonical bytes per file
```

There is one push loop, one pull loop, and one rule per file:

```python
Verdict: TypeAlias = Same | Write | Keep | Conflict

def verdict(local: bytes | None, incoming: bytes, base: str | None) -> Verdict
```

The Base decides when one is recorded. Without one, the prefix rule decides.

This changes one behaviour. A Session whose main Transcript diverged is filed
whole under `conflicts/<uuid>` today. After the change it is decided file by
file, the same way CONTEXT.md already says ("moves as a unit is not decides as
a unit"). Only the diverged files are filed, and the rest are unioned.

### 2. Five replay checks → one rule

`_index_veto` (main_size/main_sha256), `_main_mismatch`, `_residue_mismatch`,
`setup_freshness` (SETUP.stamp) and the casefold "vouched machine" renaming
all answer the same question: is this the object the Index says is current?
After the change: **an object fetched from the Archive must match what the
sealed Index records for it.** That is `tree_hash` for a tree and `stamp` for
a Setup. The Index revision high-water mark stays and is one int per
Destination. Pushes keep writing every field 0.2.x reads (`main_path`,
`main_size`, `main_sha256`, `SETUP.stamp`), so the format does not move.

As built: a Session is verified by its main Transcript's `main_sha256`, not
its `tree_hash`, because 0.2.x computed a Session's `tree_hash` from a second
read of the files, which can differ from what was packed. Project memory is
verified by `tree_hash` and a Setup by `stamp`. The casefold vouching stays,
in `stored_setup._vouched`: a case-folding filesystem can hand a Setup back
under another case. ADR-0002 has the amendment.

### 3. Validation at every use → parse once at five boundaries

Most branches are `isinstance` checks on dict fields, repeated wherever the
field is read: in the Index, the manifest, state.json, config.json and the
pairing payload. Each of those gets one parser that returns frozen dataclasses.
Code after the parser trusts its types. An Index entry that fails to parse is
still carried through unchanged and named, as it is today.

```python
def parse_index(raw: bytes) -> Index            # raises ArchiveDamaged
def parse_manifest(raw: bytes) -> Manifest
def parse_state(raw: bytes) -> State            # unusable → State.empty(), named once
def parse_config(raw: bytes) -> Config
```

### 4. Four state.json writers → one `State`

`highwater`, `setup_mark`, `bases` and `bases.record_filed` each read,
validate and rewrite state.json on their own, and each has its own
"warn once" set. After the change there is one typed `State` per Destination
(`revision`, `setup_mark`, `bases`, `filed`), loaded once when a command starts
and saved once when it ends.

### 5. Global adapter registry swapping → passing adapters explicitly

`_swapped_registry` mutates the module-level `ADAPTERS` dict so that capture
sees the effective adapters. Every function that needs them takes
`adapters: Mapping[str, Adapter]` instead. The `carry` paths a user names are
one more `Adapter(vouched=False)`.

`Item` becomes a union discriminated by kind, which removes the
`__post_init__` checks and the `item.kind == "chats"` tests:

```python
Item: TypeAlias = File | Tree | JsonStrip | Skills | Chats
```

### 6. The re-export shim in sync.py → deleted

It is 40 private names imported with `# noqa: F401` so that tests can reach
them. Tests go through the CLI and the public seams instead.

### 7. Destination template methods → a five-method `Destination` Protocol

`Destination` has public verbs wrapping `_read_blob`, `_write_blob`,
`_delete_blob`, `_list_keys`, `_confirm_write`, `_confirm_delete`,
`skips_probe`, `missing_container` and `_hidden`, across a three-level class
hierarchy. After the change (landed in PR 2; it keeps the name Destination,
which is the CONTEXT.md term):

```python
class Destination(Protocol):
    def describe(self) -> str: ...
    def read(self, key: str) -> bytes | None: ...
    def write(self, key: str, data: bytes) -> None: ...
    def delete(self, key: str) -> bool: ...
    def list(self, prefix: str = "") -> list[Key]: ...
```

`Key` is a `NewType` that `parse_key` returns. Each type checks its key itself,
so a bad key is refused however it arrives. The implementations are
`DirectoryDestination`, `GitDestination` (which holds a `DirectoryDestination`
for its clone rather than subclassing one) and `RcloneDestination`. The probe's
two type-specific questions are module functions that ask `isinstance`. The
local walk keeps its race-proof `openat` + `O_NOFOLLOW` descent, because a
write through a planted symlink would put ciphertext over a file outside the
root. It is one `_descend` function, POSIX only.

### 8. The ownership family in fs.py → `fs.write` returning a result

`owner_of`, `classify`, `plan` and `write_owned` (8 parameters) become:

```python
def write(path: Path, data: bytes, *, root: Path, force: bool = False) -> Wrote | Refused
def read(path: Path) -> bytes | Refused
```

`Refused` carries the reason. Nothing raises across the seam.

As built: the seam does not raise, but the names stayed. `fs.write_owned`
(five parameters) returns the reason it would not write, or None; `owner_of`
became `fs.held_by`; `fs.plan` still splits a batch of writes into those to
do and those something else holds; and carryon's own files go through
`fs.read_state_bytes` and `fs.write_state_bytes`. There is no `fs.write` or
`fs.read`.

### 9. Guarding ~/.carryon by inode walk → by path plus key inode

Every read today carries a `StateIdentities` set (every `(dev, ino)` under
~/.carryon, gathered by walking the directory) along with its "incomplete"
flag. The only thing that has to stay out of a Snapshot is the master key and
the config that names the Destination. After the change: refuse any path that
resolves under ~/.carryon, plus any file whose inode is `master.key`'s. That
is the same guarantee for what matters, and nothing has to be threaded
through.

As built: not built. The narrower check would stop refusing a hard link to any
other file under ~/.carryon (config.json, state.json, a backup, a filed
conflict), and the walk already reaches every leg, so it stays. ADR-0008 has
the note.

### 10. Hand-built reports → `Outcome` union and one renderer

Push and pull each keep about 20 counters and lists and print them through
about 60 branches. After the change, each tree yields one variant:

```python
Outcome: TypeAlias = Sent | Same | Landed | Kept | Filed | Skipped | Refused
```

`report.render(outcomes, verbose)` groups the outcomes by variant and counts
them. The wording is new, the exit codes stay, and ADR-0016 (output is a
summary) still holds.

As built (PRs 3b, 4b, 5b): each leg returns its report as lines
(`history_legs.push_lines`, `setup_legs.Pushed.lines`, ...) and a command
prints them in order. That removed the counters and branches this section was
about without a shared `Outcome` type, so there is no `report.py`.

### 11. Re-key statistics → cut

The near-miss, bare-`~` and non-UTF-8 counts are threaded through `PackReport`,
`UnpackReport`, `_Landed` and `RekeyStats`, and they are only printed with
`--verbose`. Re-keying becomes `canonical(rel, data, home) -> bytes` and
`expand(rel, data, home, maps) -> bytes`.

### 12. Salvaging a partial Setup push → a typed merge

`_push_partial_setup`, `_merge_setup_manifest`, `_carryable_agent`,
`_carryable_item` and `_renderable` (about 250 lines) exist to salvage a
malformed stored MANIFEST. With a typed `Manifest`, a merge is "replace the
items for the (agent, category) pairs this push carried", about 25 lines. A
stored manifest that does not parse refuses the partial push, which is already
what happens in most cases.

### 13. Two test runners → pytest

`run_tests.py`, the pytest stub, `test_harness.py` and
`.github/compare_runners.py` exist so the tests run on a bare Mac without
pytest. With 3.11 as the floor, a bare Mac needs uv or brew for Python anyway,
so the reason is gone.

### 14. The `_named_path` door in cli.py → argparse `type=` converters

Four "wants" and a shape classifier become `PathArg.dir_to_make` and friends,
used as argparse converters. They keep the same refusals: empty, NUL, `~user`,
missing parent, externally owned.

### 15. Legacy readers → dropped

No PyPI release ever wrote a plaintext Setup or `encrypt_all`. ADR-0014 (#11)
landed before the first published version (#30). So these go:

- refusing and sweeping plaintext `setups/<machine>/`
- `RETIRED` config keys
- the `index_stamp`/`stamp` fallback

### Kept as they are, rewritten smaller

- Adapter declarations and `doctor`
- the crypto format (openssl AES-256-CBC with an HMAC tag, labels, HMAC
  object names)
- the keyring backends
- pairing, init, join and recover (prompts compressed)
- handover (typed records)
- the secret scanner
- development-artifact pruning
- `resolve`
- **the Archive lock** (`lock.py`). It is an flock on `~/.carryon/archive.lock`,
  re-entrant within a process. A typed command waits `TYPED_WAIT` and then
  refuses, naming the lock. The hook job gets `lock.HeldError`. It wraps every
  Archive write, including the one Index read-modify-seal, and it keeps doing
  so once PRs 2 and 3 replace push and pull.
- **hooks** (`hooks.py`). `hooks install` and `uninstall` merge into
  `~/.claude/settings.json` and find carryon's own entries by command.
  `hook session-end` starts a detached `python -I` job: a push of the History
  only, then `status.survey()` into `~/.carryon/hook.json`. Failures go to
  `hook.log`, the job stops at 120s, it always exits 0, and it does nothing
  when no Destination is configured. `hook session-start` reads `hook.json`
  and prints one `systemMessage` line, with no network. `status` prints the
  last failure.

## Target module map

| module | job | ~lines |
|---|---|---|
| `cli.py` | argparse and dispatch, `main(argv)` | 340 |
| `arguments.py` | the path and name converters argparse runs (abstraction 14) | 220 |
| `model.py` | `Item` union, `Adapter`, `Config`, `State`, `Index`, `Manifest`, parsers | 350 |
| `adapters.py` | the four declarations | 150 |
| `fs.py` | read/write/walk, ~/.carryon guard, symlink ownership, backups | 200 |
| `rekey.py` | canonical/expand, `--map` | 165 |
| `crypto.py`, `keyring.py`, `secrets.py` | as now, typed | 300 |
| `destinations/` | `Destination` Protocol, `Key`, dir/git/rclone, `from_spec` | 760 |
| `archive.py` | `Index` parse/load/save, object put/get, probe, Setup objects | 365 |
| `entries.py` | the typed Index entries and their reader | 120 |
| `manifest.py` | `Manifest`, its parser and writer, the partial merge, neutralising | 215 |
| `tars.py` | pack, read as input, unpack | 110 |
| `discovery.py` | the two layouts read as `Tree`s; what could not be carried | 265 |
| `history.py` | members, the verification rule, `verdict`, land | 290 |
| `history_legs.py` | the History half of push and pull, and its report lines | 340 |
| `setup.py` | this machine's Setup read into memory, fail-closed; its digest | 330 |
| `setup_legs.py` | the Setup half of push and pull | 275 |
| `stored_setup.py` | which stored Setup a pull uses, and where each item lands | 210 |
| `capture.py`, `restore.py` | `carryon capture`, the Setup report, RESTORE.md | 240 |
| `lock.py` | the Archive lock, as a context manager typed on `Wait \| NoWait` | 60 |
| `hooks.py` | install/uninstall, the session-end job | 300 |
| `hook_record.py` | what the job leaves in ~/.carryon, and the two readers of it | 100 |
| `commands/` | push, pull, sync, status, resolve, init/pair, handover, doctor | 900 |
| total | | ~4,100 |

## Lint gate (pyproject.toml, CI fails on any finding)

```toml
[tool.ruff]
target-version = "py311"
[tool.ruff.lint]
select = ["ALL"]
ignore = ["D", "COM812", "T201", "S603", "S607", "CPY001"]  # CLI prints; git/rclone/openssl by design
[tool.ruff.lint.mccabe]
max-complexity = 8
[tool.ruff.lint.pylint]
max-branches = 8
max-statements = 40
max-returns = 4
max-args = 5
max-locals = 12
max-nested-blocks = 3
max-bool-expr = 3

[tool.pyright]
typeCheckingMode = "strict"
pythonVersion = "3.11"
enableTypeIgnoreComments = false
reportUnnecessaryTypeIgnoreComment = "error"
reportImplicitOverride = "error"
reportMatchNotExhaustive = "error"          # every union handled, or assert_never
reportUninitializedInstanceVariable = "error"
reportShadowedImports = "error"
```

CI runs `ruff check --ignore-noqa` and pyright, and fails any module over 400
lines. Neither a per-line escape nor a long module gets through.

The rules are the ones the agent-code guidance converges on:

- Hard complexity caps with zero warnings are the guardrail that works best
  for agent-written code ([dev.to](https://dev.to/zernie/the-feedback-loop-is-all-you-need-4pcc),
  [Doug Haber](https://medium.com/@DougHaber/keeping-ai-generated-code-under-control-with-complexity-limits-46d701b4c1e3)).
- Enforce in CI, because an agent can skip a local hook
  ([Cloudzy](https://cloudzy.com/blog/linting-for-ai-generated-code/)).
- Use an explicit select/ignore in the config rather than per-file
  suppressions ([Developers Digest](https://www.developersdigest.tech/blog/ruff-v0-16-0-zero-config-linting-analysis)).
- Pair the linter with a strict type checker ([dev.to](https://dev.to/nicolas_vbgh/the-linter-that-yells-231h)).

`FBT` (boolean traps) is the rule here that hurts most, and the one that
matters most: the `apply`, `verbose` and `force` booleans threaded everywhere
become one `Run(apply, verbose, force)` value.

## Tests

The tests drive `main(argv, env)`, where `Env` holds `home`, `prompt` and
`now`, against a `DirStore` in `tmp_path`, and assert on the files written and
the exit codes. A few focused seams get table tests:

- the five parsers, fed hostile input
- `verdict`
- `Key.parse`
- `fs.write`
- `rekey`

The hostile-archive and hostile-destination cases stay as tables at those
parsers. Tests on wording and on private functions go.

As built: `main(argv, env)` was dropped. The tests point `Path.home()` with
monkeypatch, and moving about 1,400 of them onto an `Env` would churn the
suite without changing what it proves.

## Delivery: one green PR at a time, from a worktree off main

0. **Gate.** Python floor goes to 3.11, pytest only, ruff and pyright config
   in place. CI enforces the gate on a ratchet list in `pyproject.toml`, which
   starts with `carryon/__init__.py` and `.github/gate.py` and only grows.
1. **Typed core.** `model.py` with the `Item` union, `Adapter`, `Config` and
   its parser; `adapters.py`; `fs.py`; `text.py`. Callers move onto them.
   `lock.py` moves onto `fs.py`. All five join the gate. Fixes the half of #50
   that `fs.py` takes over: `is_dir()` swallowing `ENAMETOOLONG`.
2. **Destinations.** `destinations/`, `archive.py` with the typed `Index`
   and its parser, and `tars.py`. Index entries stay JSON objects until the
   History and Setup engines type them; the one verification rule
   (abstraction 2) lands with the History, where the checks it replaces are.
3. **History**, in two PRs.
   - 3a (#57): `State` and its parser; a command loads it once and saves once.
   - 3b: `Tree` (`discovery.py`), `verdict` and the one verification rule
     (`history.py`), and one push loop and one pull loop over Sessions and
     project memory alike (`history_legs.py`). `session.py` goes. A Session
     diverges file by file, as its memory does. The rest of #50 is fixed in
     discovery, and CI adds Python 3.14 to the matrix. The lock already wraps
     push from the Index read to the seal.
4. **Setup**, in two PRs.
   - 4a: the typed formats. `manifest.py` (`Manifest`, its one parser and
     writer, the partial merge, neutralising) and `entries.py` (typed Index
     entries, all three catalogues at once). A stored MANIFEST carryon did
     not write refuses the Setup, or the partial push, by name. The Setup
     freshness check is "stamp matches Index". The legacy readers go
     (abstraction 15).
   - 4b: the capture and restore engine over the typed `Manifest`, with
     adapters passed explicitly (`_swapped_registry` and the re-export shims
     go). A Setup is collected into memory and sealed from there: nothing is
     staged on disk in the clear, and a pull reads the sealed tar as a map of
     files rather than unpacking it. Four modules rather than one, since one
     does not fit the 400-line cap: `setup.py` (collect), `setup_legs.py`
     (push and pull), `stored_setup.py` (the pull's input rules), `capture.py`
     (the command and the report).
5. **Commands**, in three PRs.
   - 5a: the leaves the commands stand on, typed and on the gate: `rekey.py`
     with its statistics cut (abstraction 11), `config.py`, `crypto.py`,
     `keyring.py`, `secrets.py`, `prompting.py`, `development.py` and the
     rclone provider table and setup. `bases.py` goes: `history.py` already
     decides by the Base, and `resolve` takes its two helpers from there.
   - 5b: sync.py becomes `commands/` (push, pull, sync, init, join, recover,
     pair), with `choosing.py` and `pairing.py` (a typed `Payload`). No
     `report.py`: since 3b and 4b each leg returns its own report lines, so
     the commands print those, and an `Outcome` union would add a layer
     without removing one (abstraction 10 is settled that way).
   - 5c: `cli.py` with argparse converters (abstraction 14), `status`,
     `resolve`, `handover`, `doctor` (`layout.py`) and `hooks.py`. The
     ratchet then covers the whole package.
     As built: the converters are `arguments.py` (`PathArg`, `Spelled`),
     because the door's prose and the parser's help text do not fit one
     400-line module. `hook_record.py` holds hook.json and hook.log, so
     `status` reads the job's record without importing the job that imports
     `status`. `handover_setup.py` is handover's AGENTS.md and MCP half. The
     gate names the package rather than listing modules, so a new module is
     gated without anyone adding it. `main(argv, env)` is not done: every
     test points `Path.home()` with monkeypatch, and moving 1,400 tests onto
     an `Env` is a change of its own.
6. **Sweep.** Dead modules, docs and CONTEXT.md, ADR notes for
   abstractions 1, 2, 9 and 15.
   As built: ADR-0002 has an amendment for 1 and 2, ADR-0008 a note that 9
   was weighed and kept, and ADR-0014 a note for 15. ADR-0009 and ADR-0010
   get notes saying where the functions they name live now; their text is
   left as decided. Test comments that named `sync.*` in the present tense
   now name the module that holds the code. `lock.lock_path` and three unused
   test helpers went. `keyring.forget_master` stays although only tests call
   it: they use it to reset the key between steps.

Each PR deletes the tests for what it replaced and adds the behaviour tests
that cover it. `tests/test_hooks.py` runs the real CLI as a subprocess, and it
passes through every PR (PR 2 changed one line of its helper, which reads the
Index's `sessions` as an attribute now):

- a session end returns in under 1.5s and the History lands
- a typed push waits for the lock, then names it
- a hook that finds the lock held skips its push
