# Developing carryon

Terms are defined in [CONTEXT.md](../CONTEXT.md), and the reasoning behind each
decision is in [docs/adr/](adr/).

## Tests

```bash
uv run --extra dev pytest -q                  # in parallel, ~40s; -n0 for serial
uv run --extra dev python .github/gate.py
```

CI runs the whole suite on macOS and Ubuntu, under Python 3.11 (the floor),
3.13 and 3.14, for every pull request that changes code or tests. It never
runs a selection of the suite: nearly every test module reaches nearly every
carryon module through its imports, so a selection would skip little and miss the
failures that matter. `.github/scope.py` skips whole jobs instead (a docs-only
change runs none), and the `ci` job is the one result to read.

A pull request also fails if the lines it changes in `carryon/` are under 90%
covered, or if total branch coverage drops below `fail_under` in
`pyproject.toml`. To see both before pushing:

```bash
uv run --extra dev coverage run -m pytest -q
uv run --extra dev coverage combine -q
uv run --extra dev coverage report            # total, against fail_under
uv run --extra dev coverage xml -q
uvx diff-cover coverage.xml --compare-branch origin/main   # changed lines
```

## The gate

`.github/gate.py` runs `ruff check --ignore-noqa` (every rule, with the
complexity caps in `pyproject.toml`) and pyright strict over every module of
each package in `[tool.carryon.gate]` `packages` (all of `carryon`) and the
scripts in its `paths`, and fails any of them over 400 lines. A new module is
gated without anyone listing it, and a package that holds no module fails the
gate rather than passing it empty. It allows no per-line escape: no `noqa`, no
`type: ignore`, no `pyright:` comment (see [simplify-plan.md](simplify-plan.md)).

What the suite does and does not exercise is in
[trust.md](trust.md#what-the-tests-do-not-cover).

## Adding an agent

Declare an `Adapter` in `carryon/adapters.py` and add it to `ADAPTERS`. The
engine reads the declaration. Each item is one variant of `model.Item`: `File`,
`Tree`, `JsonStrip` (keys stripped before it travels), `Skills`, or `Chats`
(Sessions in a `layout` the History engine knows).

```python
MY_AGENT = Adapter(
    key="my-agent",
    name="My Agent",
    detect=".myagent",
    verified_against="My Agent 3.2, macOS 15",
    platforms=("darwin",),
    items=(
        File(".myagent/config.json", "myagent/config.json", CONFIG, "settings",
             required=True),
    ),
    exclude=(Excluded(".myagent/token", "CREDENTIAL", "log in again"),),
    known_entries=("config.json", "token", "cache"),
)
```

Set `verified_against` to a version you actually checked. `known_entries`
lists every top-level name you know about; anything else is reported by
`doctor`, which is how a layout change gets noticed. An agent whose Sessions
sit in a shape the History engine has no layout for carries its Setup only;
adding that shape is engine work rather than a declaration.

## Platform support

Every adapter is declared for `darwin` and was checked there; only the
`~/.agents` one also claims Linux. The test suite runs on macOS and Ubuntu in
CI, which shows carryon itself works on Linux. It does not show where an agent
keeps its files there, which is what an adapter's platform claim is about.
Nothing has been run on Windows.

`doctor` tells you when you are on a platform an adapter does not cover, and an
adapter's `verified_against` records the version and OS it was actually checked
on rather than a guess.

## Releasing

Bump `__version__` in `carryon/__init__.py` and merge it. Then the maintainer
pushes a matching tag from `main`:

```bash
git fetch origin && git tag vX.Y.Z origin/main && git push origin vX.Y.Z
```

`.github/workflows/release.yml` runs the full suite, checks the tag matches the
version, builds and installs the wheel, then publishes `agent-carryon` to PyPI
through trusted publishing.
