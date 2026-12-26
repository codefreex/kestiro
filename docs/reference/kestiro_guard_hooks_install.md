# kestiro guard hooks install

Add the Guard hook to each coding agent found on this machine

```text
Adds a hook that asks Guard before each action, in the format each agent documents. The original
settings file is backed up first and restored by kestiro guard hooks uninstall. Running it again
changes nothing. Agents without a pre-action hook (Codex, VS Code, Claude Desktop) are listed with
what to do instead.

Usage:
  kestiro guard hooks install [flags]

Flags:
      --agent strings          only these agents (claude-code, cursor, codex, opencode, copilot-cli, gemini-cli, vscode, windsurf, claude-desktop)
      --delete-threshold int   hold commands that delete more files than this (default 50)
      --dry-run                show what would change without writing anything
      --enforce                enforce the rules at once instead of starting in monitor mode
      --force                  install even for agents that do not look installed
      --project-scope          install into this project's agent settings instead of your user settings
      --protect strings        branches agents may not push to (default main, master, trunk, production, prod, release, release/*)

Global Flags:
      --budget float     spending cap for this command in USD (default 5)
      --config string    config file (default ~/.kestiro/config.yaml)
      --json             machine-readable output
      --model string     model for this command, as provider:model
      --no-color         plain output
      --no-update        never contact the update server
      --offline          no network except the local model endpoint
      --project string   project folder (default: current folder)
  -v, --verbose count    more logging (-v, -vv)
      --yes              answer yes to confirmations (never skips scope checks)
```

Part of [kestiro guard hooks](kestiro_guard_hooks.md).
