"""The Adapters: one declaration per agent, and nothing else (docs/development.md)."""

import pathlib

from .model import (
    CAPABILITY,
    CONFIG,
    KNOWLEDGE,
    Adapter,
    Chats,
    Excluded,
    File,
    JsonStrip,
    Skills,
    Tree,
)

CLAUDE_CODE = Adapter(
    key="claude-code",
    name="Claude Code",
    detect=".claude",
    verified_against="Claude Code 2.1.220, macOS 15",
    items=(
        File(".claude/settings.json", "claude/settings.json", CONFIG,
             "model, permissions, hooks", required=True),
        File(".claude/settings.local.json", "claude/settings.local.json", CONFIG,
             "local overrides"),
        File(".claude/keybindings.json", "claude/keybindings.json", CONFIG, "key bindings"),
        File(".claude/CLAUDE.md", "claude/CLAUDE.md", KNOWLEDGE, "global instructions"),
        Skills(".claude/skills", "claude/skills", CAPABILITY,
               "symlinks re-resolve; real dirs must be carried",
               resolvable_via=".agents/skills"),
        Tree(".claude/agents", "claude/agents", CAPABILITY, "subagents"),
        Tree(".claude/commands", "claude/commands", CAPABILITY, "slash commands"),
        File(".claude/plugins/installed_plugins.json", "claude/plugins/installed_plugins.json",
             CAPABILITY, "manifest; plugins are re-resolved, not copied"),
        File(".claude/plugins/known_marketplaces.json",
             "claude/plugins/known_marketplaces.json", CAPABILITY, "marketplace list"),
        Chats(".claude/projects", "history/claude-code", "sessions and per-project memory",
              layout="claude-projects"),
    ),
    exclude=(
        Excluded(".claude.json", "machine identity, caches, config",
                 "holds machineID and onboarding state"),
        Excluded(".claude/{cache,paste-cache,stats-cache.json}", "caches", "regenerated"),
        Excluded(".claude/{daemon*,telemetry,ide}", "runtime state", "regenerated"),
        Excluded(".claude/{shell-snapshots,file-history,downloads}",
                 "machine-local history", "regenerated"),
        Excluded(".claude/{sessions,session-env,tasks,jobs}", "live run state", "not portable"),
        Excluded(".claude/history.jsonl", "prompt history",
                 "prompt-box recall, not a Transcript - the History carries Sessions, and "
                 "this is neither part of one nor needed to resume"),
        Excluded(".claude/backups", "config backups", "belong to the old machine"),
    ),
    known_entries=(
        "settings.json", "settings.local.json", "keybindings.json", "CLAUDE.md",
        "skills", "agents", "commands", "plugins", "projects",
        "cache", "paste-cache", "stats-cache.json", "telemetry", "ide",
        "daemon*", "shell-snapshots", "file-history", "downloads",
        "sessions", "session-env", "tasks", "jobs", "backups",
        "history.jsonl", ".last-cleanup", ".last-update-result.json",
        "statsig", "todos", ".DS_Store",
    ),
)

CODEX = Adapter(
    key="codex",
    name="OpenAI Codex CLI",
    detect=".codex",
    verified_against="macOS 15, ~/.codex layout as of 2026-07-31",
    items=(
        File(".codex/config.toml", "codex/config.toml", CONFIG, "config", required=True),
        File(".codex/AGENTS.md", "codex/AGENTS.md", KNOWLEDGE, "global instructions"),
        Tree(".codex/memories", "codex/memories", KNOWLEDGE, "memories"),
        Chats(".codex/sessions", "history/codex", "rollout transcripts, one flat Session each",
              layout="codex-rollouts"),
    ),
    exclude=(
        Excluded(".codex/auth.json", "CREDENTIAL", "log in again on the new machine"),
        Excluded(".codex/installation_id", "machine identity", "regenerated on install"),
        Excluded(".codex/skills/", "vendor skills under .system, and any of your own beside them",
                 "the vendor ones are recreated by the install and carrying them pins a stale "
                 "version; carryon has no way yet to take your own without them, so none of "
                 "this directory travels - copy it by hand if you keep skills here"),
        Excluded(".codex/{state_*.sqlite*,logs_*.sqlite}", "opaque local state", "not portable"),
        Excluded(".codex/{cache,tmp,.tmp,log,logs,shell_snapshots,models_cache.json}",
                 "caches and machine-local scratch", "regenerated"),
        Excluded(".codex/version.json", "the installed Codex version",
                 "written by the install; the new machine's own is the true one"),
        Excluded(".codex/history.jsonl", "prompt history",
                 "prompt-box recall, not a Transcript - not part of the History"),
        Excluded(".codex/.personality_migration", "one-time migration marker",
                 "written by the install; means nothing on a fresh machine"),
    ),
    known_entries=(
        "config.toml", "AGENTS.md", "memories", "skills",
        "auth.json", "sessions", "installation_id", "version.json",
        "state_*.sqlite*", "logs_*.sqlite", "models_cache.json",
        "cache", "tmp", "log", "logs", "shell_snapshots", "history.jsonl",
        ".personality_migration", ".tmp", ".DS_Store",
    ),
)

CURSOR = Adapter(
    key="cursor",
    name="Cursor",
    detect=".cursor",
    verified_against="macOS 15, ~/.cursor layout as of 2026-07-31",
    items=(
        JsonStrip(".cursor/cli-config.json", "cursor/cli-config.json", CONFIG,
                  "authInfo (email, team and user ids) removed",
                  strip=("authInfo",), required=True),
        Tree(".cursor/rules", "cursor/rules", KNOWLEDGE, "rules"),
        Tree(".cursor/commands", "cursor/commands", CAPABILITY, "commands"),
        Tree(".cursor/agents", "cursor/agents", CAPABILITY, "subagents"),
        File(".cursor/skills-cursor/.sync-manifest.json",
             "cursor/skills-cursor.sync-manifest.json", CAPABILITY,
             "inventory only; Cursor re-syncs the skills themselves"),
    ),
    exclude=(
        Excluded(".cursor/extensions/", "editor extensions, often 300M+",
                 "re-install from the marketplace"),
        Excluded(".cursor/projects/", "chat and session state", "no tool re-keys it"),
        Excluded(".cursor/skills-cursor/*/", "vendor-synced skills",
                 "Cursor re-syncs them; the manifest is kept to check against"),
        Excluded(".cursor/{ide_state.json,ai-tracking,blocklist}", "machine-local",
                 "regenerated"),
        Excluded(".cursor/plugins/", "installed CLI plugins",
                 "Cursor resolves these itself; a copied plugin tree pins a stale version "
                 "and carries whatever it was built against"),
        Excluded(".cursor/{argv.json,unified_repo_list.json}",
                 "launcher flags and the local repo list",
                 "both name paths and hardware on the old machine"),
        Excluded("~/Library/Application Support/Cursor/", "editor state",
                 "out of scope - editor config, not agent state"),
        Excluded("~/Library/Application Support/Cursor/User/workspaceStorage/", "chat state",
                 "lives in app storage as opaque per-workspace databases, not as transcripts "
                 "under ~/.cursor - no History is carried for this agent"),
        Excluded(".cursor/.gitignore", "Cursor-managed ignore rules",
                 "Cursor rewrites it; note that its existence means Cursor expects people to "
                 "version-control ~/.cursor"),
    ),
    known_entries=(
        "cli-config.json", "rules", "commands", "agents", "skills-cursor",
        "plugins", "extensions", "projects", "ide_state.json", "ai-tracking",
        "blocklist", "argv.json", "unified_repo_list.json",
        ".gitignore", ".DS_Store",
    ),
)

AGENTS_CONVENTION = Adapter(
    key="agents-convention",
    name="Cross-agent skills (~/.agents)",
    detect=".agents",
    verified_against=".skill-lock.json version 3",
    platforms=("darwin", "linux"),
    items=(
        File(".agents/.skill-lock.json", "agents/.skill-lock.json", CAPABILITY,
             "upstream repo and hash per skill - the re-resolve source of truth",
             required=True),
    ),
    exclude=(
        Excluded(".agents/skills/", "skills with a recorded upstream",
                 "re-installed from .skill-lock.json rather than copied"),
    ),
    known_entries=(".skill-lock.json", "skills", "agents", ".DS_Store"),
)

ADAPTERS: dict[str, Adapter] = {
    a.key: a for a in (CLAUDE_CODE, CODEX, CURSOR, AGENTS_CONVENTION)
}


def present(path: pathlib.Path) -> bool:
    """Whether anything stands at `path`; a path this machine will not answer about is absent."""
    try:
        return path.exists()
    except (OSError, ValueError):
        return False


def is_installed(key: str, home: pathlib.Path) -> bool:
    return present(home / ADAPTERS[key].detect)


def installed(home: pathlib.Path) -> list[str]:
    return [key for key in ADAPTERS if is_installed(key, home)]
