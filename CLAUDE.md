## Agent skills

### Issue tracker

Issues live in GitHub Issues on MarShaikh/carryon (via `gh`). See `docs/agents/issue-tracker.md`.

### Triage labels

Default vocabulary: `needs-triage`, `needs-info`, `ready-for-agent`, `ready-for-human`, `wontfix`. See `docs/agents/triage-labels.md`.

### Domain docs

Single-context: `CONTEXT.md` (glossary) and `docs/adr/` at the repo root. See `docs/agents/domain.md`.

### Tests and CI

CI fails a pull request whose changed lines in `carryon/` are under 90% covered: test what you change. Commands to check before pushing are in `docs/development.md#tests`.

## Working rules

Read `docs/agents/working-rules.md` before you delete, rename or move code, write an ADR or plan note, push, or write a pull request body.

- **Contract:** the CLI, the on-disk formats (Archive, Index, config.json, state.json) and the ADR guarantees survive any refactor. A failing `tests/test_journeys.py` is a regression: fix the code.
- **Sweep:** after a delete, rename or move, `git grep` the old name across the whole repo, `.github/`, `docs/` and `README.md` included.
- **Gate:** when a cap bites, split the function or module. The gate refuses `noqa`, `type: ignore` and `pyright:` comments.
- **Floor:** ask the user before lowering `fail_under` or loosening `[tool.ruff]`, `[tool.pyright]` or `[tool.carryon.gate]`.
- **Tests:** watch each new test fail with the fix disabled before keeping it.
- **ADRs** are records: append a dated note, and check each claim in it against the code or `git show`.
- **Printed output** says what happened and what to do next, in CONTEXT.md terms, with no ADR citations or internals.
- **Push:** ask first; run the gate and the suite on Python 3.11, 3.13 and 3.14 before; the user merges.
