# kestiro guard init

Create a starter policy from an agent's MCP config

```text
Read the MCP servers from an agent's config file (Claude Desktop, Claude Code .mcp.json, Cursor,
Windsurf, VS Code or opencode) and write a starter policy to ~/.kestiro/guard/policy.yaml.

The starter policy is in monitor mode: it records what it would block but blocks nothing. It already
holds back the dangerous basics: running downloaded scripts, wiping disks, reading keys and .env files,
and sending secrets. Values of environment variables in the config are never copied.

Usage:
  kestiro guard init [mcp config] [--from <mcp config>] [flags]

Examples:
  kestiro guard init ~/.cursor/mcp.json
  kestiro guard init --from ~/.cursor/mcp.json
  kestiro guard init --from .mcp.json --agent billing-bot --team finance

Flags:
      --agent string   agent name (default: the config's folder name)
      --force          replace an existing policy
      --from string    MCP config file to read
      --out string     where to write the policy (default ~/.kestiro/guard/policy.yaml)
      --team string    team the agent belongs to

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
