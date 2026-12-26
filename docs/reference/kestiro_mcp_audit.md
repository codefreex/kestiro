# kestiro mcp audit

Check MCP servers and coding-agent settings for risks

```text
Reads every coding agent's MCP servers, permissions, hooks and instruction files and reports:
packages started without a fixed version, secrets written into configs, remote servers without
encryption or sign-in, servers given the whole disk or home folder, settings that let an agent act
without asking, hooks that run commands by themselves, hidden characters, and (when tool lists are
available) tool descriptions that carry instructions for the model, two servers offering the same
tool name, and tools that changed since you pinned them.

When a server starts from a source file on this computer (Python, JavaScript, TypeScript, Go or C#),
its code is read too: tools that pass the model's text to a shell, a database, a file path, a web
address, code or an object loader, tools that return all environment variables, and servers that are
open to the network without a sign-in. The code is never started for this.

Tool lists come from the last kestiro mcp pin, from --tools <file>, or from --connect, which starts
each server to ask for its tools.

Usage:
  kestiro mcp audit [server...] [flags]

Flags:
      --agent strings      only servers of these agents (claude-code, cursor, codex, opencode, copilot-cli, gemini-cli, vscode, windsurf, claude-desktop)
      --all                also show informational notes about tool inputs
      --connect            start each server (or connect to it) to check its tools
      --fail-on string     exit with code 1 when a finding is at or above this severity (default "high")
      --save               record the results as findings of this project (numbered KST-n)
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
