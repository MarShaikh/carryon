# carryon

[![CI](https://github.com/MarShaikh/carryon/actions/workflows/tests.yml/badge.svg)](https://github.com/MarShaikh/carryon/actions/workflows/tests.yml)
[![PyPI](https://img.shields.io/pypi/v/agent-carryon)](https://pypi.org/project/agent-carryon/)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)](https://github.com/MarShaikh/carryon/blob/main/pyproject.toml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](https://github.com/MarShaikh/carryon/blob/main/LICENSE)

Carry your AI coding agent between machines — chat sessions, project memory, settings, skills, subagents, and instructions — encrypted end-to-end with zero Python dependencies.

Supports **Claude Code**, **Codex CLI**, **Cursor**, and the **`~/.agents`** skills convention. Everything is encrypted before it leaves your machine, and every command previews a plan before writing anything.

![Two machines, five commands: init, push and pair on a laptop, then init --join and pull on a desktop](https://raw.githubusercontent.com/MarShaikh/carryon/main/docs/demo/demo.gif)

---

## Why carryon

- **End-to-end encrypted by default.** Both your [Setup](https://github.com/MarShaikh/carryon/blob/main/CONTEXT.md) and your [History](https://github.com/MarShaikh/carryon/blob/main/CONTEXT.md) are encrypted locally with `openssl` (AES-256-CBC + HMAC) before they reach storage. The [Destination](https://github.com/MarShaikh/carryon/blob/main/CONTEXT.md) never sees plaintext or filenames.
- **No passphrases to invent, no key files to copy.** `carryon init` stores a master key in your OS keychain and prints a recovery key once. `carryon pair` hands the key to another machine under a single-use, 24-hour code.
- **Dry-run first, `--apply` to write.** Every command that changes files prints its plan first and touches nothing until you pass `--apply`.
- **Non-destructive by design.** History is unioned and never deleted. Setup overwrites are backed up to `~/.carryon/backups/` first, and files managed by another tool (such as dotfiles symlinks) are skipped and named.
- **Safe conflict handling.** When two machines edit the same file, carryon keeps your local copy and files the Archive's copy under `~/.carryon/conflicts/` (file by file) so you can merge and run `carryon resolve`.
- **Automatic path portability.** Paths under `$HOME` are rewritten to a machine-neutral form on push and expanded to the new machine's home on pull. External paths can be remapped with `--map OLD=NEW`.
- **Zero Python dependencies.** Pure Python standard library plus the system `openssl` already installed on macOS and Linux.

## What it carries

Carryon separates each machine's [Snapshot](https://github.com/MarShaikh/carryon/blob/main/CONTEXT.md) into two halves with different rules: **History** accumulates and is never deleted; **Setup** is replaced deliberately after a backup.

| Agent | Setup (settings, skills, instructions) | History (chat sessions & memory) |
| --- | --- | --- |
| **Claude Code** (`~/.claude`) | `settings.json`, `settings.local.json`, `keybindings.json`, `CLAUDE.md`, skills, subagents, slash commands, plugin & marketplace manifests | Sessions and per-project memory (`projects/`) |
| **Codex CLI** (`~/.codex`) | `config.toml`, `AGENTS.md`, `memories/` | Rollout transcripts (`sessions/`) |
| **Cursor** (`~/.cursor`) | `cli-config.json` (with `authInfo` stripped), rules, commands, subagents, skills sync manifest | — |
| **`~/.agents`** | `.skill-lock.json` | — |

Run `carryon list` to preview exactly what carryon detects on your machine. You can exclude specific paths or add extra files under `$HOME` (such as `~/.config/ghostty/config`) via `excludes` and `carry` in `~/.carryon/config.json` — see [Choosing what moves](https://github.com/MarShaikh/carryon/blob/main/docs/guide.md#choosing-what-moves).

## Installation

```bash
uv tool install agent-carryon
```

Or with `pipx`:

```bash
pipx install agent-carryon
```

- **Package name:** `agent-carryon` (the CLI command is `carryon`)
- **Requirements:** macOS or Linux, Python 3.11+, and `openssl`
- **Headless Linux (no OS keyring):** pass `--key-file` to `carryon init` to keep the master key in `~/.carryon/master.key` (`0600`)

## Quick start

You need a **Destination** that both machines can reach:

| Destination | Example `--dest` | Notes |
| --- | --- | --- |
| **Synced folder** | `~/Dropbox/carryon` | Simplest option (Dropbox, iCloud Drive, Google Drive, Syncthing) |
| **Private git repo** | `git@github.com:you/carryon-archive.git` | Uses your existing git credentials |
| **Cloud / SFTP via rclone** | `rclone:carryon:my-bucket` | Interactive `carryon init` can configure Cloudflare R2, S3, GCS, or SFTP ([R2 guide](https://github.com/MarShaikh/carryon/blob/main/docs/guide.md#cloudflare-r2-through-rclone)) |

### 1. Set up the first machine

```bash
carryon init --dest ~/Dropbox/carryon
```

`init` verifies the Destination works, stores a new master key in your OS keychain, and prints your recovery key **once**:

```text
Your recovery key - shown once, never stored by carryon:

    R5EB-RK4X-YNQE-L2UN-2IFV-4F76-HWQY-KCDW
```

Save that recovery key in your password manager. If every paired machine loses its key, it is the only way back into your [Archive](https://github.com/MarShaikh/carryon/blob/main/CONTEXT.md) — there is no reset.

Push your Setup and History (omit `--apply` first if you want to preview the plan):

```bash
carryon push --apply
```

```text
Setup: pushed, encrypted (Claude Code)
  possible secrets in 1 file, carried encrypted:
    .claude/settings.json (anthropic-key)
History: 24 Sessions pushed (0 unchanged), 8 project memories pushed (0 unchanged)
```

Mint a one-time pairing code for your next machine:

```bash
carryon pair
```

### 2. Join from the second machine

Run the join command printed by `carryon pair`, then pull:

```bash
carryon init --join PRET-805J-98XQ-2NVD --dest ~/Dropbox/carryon
carryon pull --apply
```

`--join` fetches the master key wrapped under the one-time code (valid for 24 hours, burned after use) so you never copy raw keys around. `pull --apply` unions the Archive's History into this machine's and applies the Setup after backing up any overwritten files to `~/.carryon/backups/`.

## Everyday workflow

```bash
carryon status                         # see what is out of step and how to fix it
carryon sync --apply                   # sync History both ways (pull, then push)
carryon push --apply                   # push Setup + History after changing settings or skills
carryon pull --apply                   # pull Setup + History onto another machine
carryon resolve <path> --apply         # finish resolving a merged project-memory conflict
```

`sync` moves **History only** (pull first, then push) so routine session syncing never surprises your local settings. Push and pull Setup deliberately whenever you change skills, instructions, or settings.

### Optional: push History when a Claude Code session ends

Carryon has no daemon or background scheduler. If you want Claude Code sessions pushed automatically when a session closes, opt in with:

```bash
carryon hooks install --apply
```

This adds two hooks to `~/.claude/settings.json` while keeping your existing settings and hooks:

- **On session end:** pushes History in the background (never pushes Setup, never pulls, never blocks Claude Code).
- **On session start:** prints a one-line notice if the last session end saw Sessions or a newer Setup waiting to pull (offline — reads local state only).

See [Pushing when a session ends](https://github.com/MarShaikh/carryon/blob/main/docs/guide.md#pushing-when-a-session-ends) for details and uninstall steps.

### Key recovery

- **One machine lost its key:** run `carryon pair` on a machine that still has it, then `carryon init --join CODE` on the affected machine.
- **No machine has the key:** run `carryon init --recover` and enter your recovery key at the prompt.

## Moving from Codex CLI to Claude Code

Carryon also includes a local handover command that moves your Codex CLI working state into Claude Code on the same machine:

```bash
carryon handover codex claude-code          # preview what will be converted
carryon handover codex claude-code --apply  # write Sessions, AGENTS.md import, and MCP servers
```

- Converts each Codex Session into a Claude Code Session that `claude --resume` can open (leaving your Codex files untouched).
- Imports `~/.codex/AGENTS.md` from `~/.claude/CLAUDE.md`.
- Adds Codex MCP servers to Claude Code via `claude mcp add-json`.

*(Moving the other direction — Claude Code to Codex — is already built into Codex via `/import`.)*

## How it compares

Several tools move AI coding agent state between machines. Most cover Claude Code only, or move chat sessions without setup or conflict handling:

| Tool | Agents | What moves | Storage | Encryption |
| --- | --- | --- | --- | --- |
| **carryon** | Claude Code, Codex CLI, Cursor, `~/.agents` | Sessions & project memory (Claude Code, Codex); Setup for all four; Codex → Claude Code handover | Synced folder, git, or rclone (R2, S3, GCS, SFTP, …) | Always; one-time pairing code + recovery key |
| [claude-sync](https://github.com/tawanorg/claude-sync) | Claude Code | Sessions, memory, settings, skills, agents, plugins | R2, S3, GCS, S3-compatible, WebDAV | Always (age); shared passphrase or copied key file |
| [claude-code-sync](https://github.com/perfectra1n/claude-code-sync) | Claude Code | Chat history, settings, skills, agents, memory | Git | Not built in |
| [claude-brain](https://github.com/toroleapinc/claude-brain) | Claude Code (plugin) | Memory, skills, agents, rules, settings (not transcripts) | Git | Optional (age) |
| [codex-claude-transfer](https://github.com/ahmojo/codex-claude-transfer) | Claude Code, Codex | Sessions (memory optional); cross-agent transfer | Archive file or LAN sync | Optional (age) |
| [entangle](https://github.com/gowtham-sai-yadav/entangle) | Claude Code, Codex, opencode | Single Session to anyone; full machine for Claude Code | Direct transfer via 3-word code or file | In transit; likely secrets scrubbed |

**What carryon intentionally does not do:** it runs no background daemon or timer (only opt-in Claude Code session hooks that push History), it does not send a live Session to another person (use `entangle` for that), and it does not overwrite conflicting edits silently.

## Documentation

- [User guide](https://github.com/MarShaikh/carryon/blob/main/docs/guide.md) — every command, what moves for each agent, `config.json` customization, Destinations (including Cloudflare R2), hooks, conflicts, and troubleshooting refusals.
- [Security & trust model](https://github.com/MarShaikh/carryon/blob/main/docs/trust.md) — encryption format, what a Destination can and cannot see or forge, pairing, and recovery.
- [Development guide](https://github.com/MarShaikh/carryon/blob/main/docs/development.md) — running tests, lint/type gate, adding an agent Adapter, and releasing.
- [Domain glossary (`CONTEXT.md`)](https://github.com/MarShaikh/carryon/blob/main/CONTEXT.md) — exact definitions of Snapshot, Archive, Setup, History, Session, and Destination.
- [Architecture Decision Records](https://github.com/MarShaikh/carryon/tree/main/docs/adr) — the reasoning behind every design decision.

## License

[MIT](https://github.com/MarShaikh/carryon/blob/main/LICENSE). Credential detection rules ported from [entangle](https://github.com/gowtham-sai-yadav/entangle) (MIT, © 2026 Gowtham Sai Yadav).
