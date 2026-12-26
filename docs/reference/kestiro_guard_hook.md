# kestiro guard hook

Checks one coding-agent action (run by the agents, not by people)

```text
Coding agents run this before each action, with the action as JSON on standard input. It answers in
the agent's own format. Install it with kestiro guard hooks install rather than by hand.

Usage:
  kestiro guard hook [flags]

Flags:
      --agent string   the agent that is calling (claude-code, cursor, codex, opencode, copilot-cli, gemini-cli, vscode, windsurf, claude-desktop)
      --time int       seconds the agent waits for this answer, as set in its hook settings (default 30)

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

Part of [kestiro guard](kestiro_guard.md).
