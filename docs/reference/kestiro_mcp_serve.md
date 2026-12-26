# kestiro mcp serve

Let coding agents use Kestiro as an MCP server (stdio)

```text
Runs Kestiro as an MCP server on standard input and output, for coding agents such as Claude Code,
Cursor or VS Code. The agent can list and read this project's findings, scan the files changed since a
git ref, and check a package before installing it. Nothing is pushed, changed or sent anywhere, and the
scan never uses a model, so it costs nothing.

Add it to your agent's MCP settings, for example:
  {"mcpServers": {"kestiro": {"command": "kestiro", "args": ["mcp", "serve", "--project", "/path/to/repo"]}}}

Usage:
  kestiro mcp serve [flags]

Examples:
  kestiro mcp serve
  kestiro mcp serve --project ./services/api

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
