# Working rules

Lessons from the simplification rewrite (`docs/simplify-plan.md`, PRs #52 to
#64) and the work around it. Each rule names the catch it came from.

## The contract

- The CLI (commands and flags), the on-disk formats (Archive objects, Index,
  `config.json`, `state.json`) and every ADR guarantee survive any refactor.
  Internals, printed wording and edge-case branches may change. (The rewrite's
  terms, `docs/simplify-plan.md` opening.)
- `tests/test_journeys.py` drives only the installed `carryon` command, so a
  failure there means the contract changed: fix the code. (#56)
- `tests/test_hooks.py` holds the ADR-0019 guarantees. Its assertions stay as
  they are; an import or entry-point line may follow a move, and the PR body
  says which lines changed. (#54, #62)
- Settled, and reopened only by the user: abstraction 9 was not built (the
  `config.state_identities` walk stays, ADR-0008 note); `main(argv, env)` was
  dropped and tests monkeypatch `Path.home()`; `keyring.forget_master` stays.
  The reasons are in the plan's "As built" notes.

## Changing code

- **Sweep after a rename.** When you delete, rename or move a function,
  module or file, `git grep` the old name across the whole repo: `.github/`,
  `docs/`, `README.md` and `CONTEXT.md` as well as `carryon/` and `tests/`.
  Fix present-tense mentions; a past-tense account stays as a record.
  (#62: `.github/interop.py` still imported `carryon.sync`. #64: `trust.md`,
  `guide.md` and `development.md` still described removed code.)
- **Meet the gate by reshaping the code.** When ruff's complexity caps or the
  400-line cap bite, split the function or the module; the gate refuses
  `noqa`, `type: ignore` and `pyright:` comments. A catch-all that ruff
  forbids becomes a small typed helper, as `hooks._Caught` did. (#63; the
  arguments.py, hook_record.py and setup module splits in the plan.)
- **Prose lives in the ADRs.** A module docstring is five lines or fewer, and a
  comment states a reason the code cannot show. (Plan, "Where it starts";
  ruff's `D` is ignored for this reason.)
- **Prove each new test.** Disable the fix and watch the test fail before you
  keep it. A test that passes either way pins nothing. (#58: a whole-tree
  refusal test passed with the guard per member. #59: name-refusal tests
  passed on the tmp_path name.)
- **Coverage.** Changed lines in `carryon/` need 90%; the total keeps
  `fail_under`. If deleting code and its tests drops the total under the
  floor, ask the user whether to add tests or lower it. (#55)
- **Gate settings are the user's.** `[tool.ruff]`, `[tool.pyright]`,
  `[tool.carryon.gate]` and `fail_under` were chosen with the user; ask before
  loosening any of them. (Rewrite decisions, 2026-12-06.)

## Printed output

A refusal, hint or report says what happened and what to do next, in
CONTEXT.md terms. It cites no ADR and names no internals: exception types,
JSON keys, tool commands, Python details. The reasoning goes in comments and
ADRs. `tests/test_plain_refusals.py` guards the ADR citations. (ADR-0016; #67
stripped the leaks the rewrite had left.)

## ADRs and plan notes

- **ADRs are records.** Append a dated note at the end
  (`> Note, YYYY-MM-DD (why).`, or `> Amendment, ...` when the decision
  changes); leave the decided text and the names in it as they are. (#64)
- **Check every claim before writing it**, against the code or `git show` of
  the removed code. (#64: the first ADR-0002 note had `_main_mismatch` and
  `_residue_mismatch` reversed; the first ADR-0014 note misdescribed
  `index_stamp`.)
- **Numbers:** ADR-0017 is reserved for #24, which is the user's decision. A
  new ADR takes the next free number after the highest in `docs/adr/`.
- When work departs from `docs/simplify-plan.md` or another plan, add an
  "As built:" note there in the same PR.

## Before a push

Work in a worktree off `origin/main`; a checkout you did not create may hold
another agent's work. Pushing and merging are the user's call: ask before
`git push`, and leave the merge to them.

```bash
uv run -q --extra dev python .github/gate.py
uv run -q --python 3.11 --extra dev pytest -q -p no:cacheprovider tests
uv run -q --python 3.13 --extra dev pytest -q -p no:cacheprovider tests
uv run -q --python 3.14 --extra dev pytest -q -p no:cacheprovider tests
GIT_SSH_COMMAND="ssh -o BatchMode=yes" git push   # a plain push can stall on an ssh prompt
```

Coverage commands are in `docs/development.md#tests`. CI runs all three
Pythons on macOS and Ubuntu; 3.14 has failed alone before (#50).

## The pull request body

- **Sections:** Summary, Evidence (before and after, with the commands run),
  Merge Danger (Door: one-way or two-way; Blast Radius).
- **Measure last.** Take every number (tests passed, coverage, line and branch
  counts) after the final commit, from the diff itself, and rerun them after a
  review round. (#58 reported a 3.14 count from before its last test was
  added.)
- **Flag contract edits:** any change to `tests/test_journeys.py` or
  `tests/test_hooks.py`, by line. (#61)
