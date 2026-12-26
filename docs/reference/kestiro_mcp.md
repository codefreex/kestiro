# kestiro mcp

Audit MCP servers and coding-agent settings, and pin MCP tools

```text
Finds the coding agents on this machine (Claude Code, Cursor, Codex, opencode, GitHub Copilot CLI,
Gemini CLI, VS Code, Windsurf, Claude Desktop), reads their MCP servers, permissions and hooks, and
reports what puts you at risk. Nothing is changed.

Pin a server's tools to approve their current definitions; Guard then blocks any tool whose name,
description or inputs change later.

Usage:
  kestiro mcp [command]

Available Commands:
  audit       Check MCP servers and coding-agent settings for risks
  pin         Approve the current tool definitions of MCP servers
  serve       Let coding agents use Kestiro as an MCP server (stdio)
  verify-pins Check that pinned MCP tools have not changed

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

Use "kestiro mcp [command] --help" for more information about a command.
```

Part of [kestiro](kestiro.md).

## Commands

- [kestiro mcp audit](kestiro_mcp_audit.md): Check MCP servers and coding-agent settings for risks
- [kestiro mcp pin](kestiro_mcp_pin.md): Approve the current tool definitions of MCP servers
- [kestiro mcp serve](kestiro_mcp_serve.md): Let coding agents use Kestiro as an MCP server (stdio)
- [kestiro mcp verify-pins](kestiro_mcp_verify-pins.md): Check that pinned MCP tools have not changed
