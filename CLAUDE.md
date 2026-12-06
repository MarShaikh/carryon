## Agent skills

### Issue tracker

Issues live in GitHub Issues on MarShaikh/carryon (via `gh`). See `docs/agents/issue-tracker.md`.

### Triage labels

Default vocabulary: `needs-triage`, `needs-info`, `ready-for-agent`, `ready-for-human`, `wontfix`. See `docs/agents/triage-labels.md`.

### Domain docs

Single-context: `CONTEXT.md` (glossary) and `docs/adr/` at the repo root. See `docs/agents/domain.md`.

### Tests and CI

CI fails a pull request whose changed lines in `carryon/` are under 90% covered: test what you change. Commands to check before pushing are in `docs/development.md#tests`.
