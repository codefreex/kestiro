# kestiro mcp pin

Approve the current tool definitions of MCP servers

```text
Lists each server's tools and records a fingerprint of every tool's name, description and inputs.
From then on Guard blocks any tool whose definition changes, until someone pins it again.
Tools whose descriptions carry instructions for the model or hide characters are not pinned
unless you pass --include-flagged.

Without server names, every enabled server is pinned, but a tool that changed since it was pinned
is left out: name its server (kestiro mcp pin <server>) to accept the change. Listing tools starts
stdio servers on this machine, so Kestiro asks first (or pass --yes).

Usage:
  kestiro mcp pin [server...] [flags]

Flags:
      --agent strings      only servers of these agents (claude-code, cursor, codex, opencode, copilot-cli, gemini-cli, vscode, windsurf, claude-desktop)
      --include-flagged    also pin tools whose descriptions look like instructions or hide characters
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
