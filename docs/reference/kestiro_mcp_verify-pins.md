# kestiro mcp verify-pins

Check that pinned MCP tools have not changed

```text
Lists each server's tools again and compares them with what was pinned. A changed tool may mean the
server was altered after you approved it; Guard blocks such tools until they are pinned again.
Exits with code 1 when a pinned tool changed.

Usage:
  kestiro mcp verify-pins [server...] [flags]

Flags:
      --agent strings      only servers of these agents (claude-code, cursor, codex, opencode, copilot-cli, gemini-cli, vscode, windsurf, claude-desktop)
      --server string      server name for a --tools file that lists one server
      --timeout duration   how long to wait for each server (default 45s)
      --tools string       read tool lists from a JSON file instead of starting servers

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

Part of [kestiro mcp](kestiro_mcp.md).
