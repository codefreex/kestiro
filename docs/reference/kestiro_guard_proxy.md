# kestiro guard proxy

Run a stdio MCP server with every tool call checked by Guard

```text
Starts a stdio MCP server and relays its messages. tools/list is checked for changed or look-alike tools,
tools/call goes through your policy (and may wait for approval), and results with injected instructions are
held back. Everything else passes through unchanged.

guard run writes this command into the agent's MCP settings for you. You can also use it directly as a
server's command. Inside guard run it reports to the run's gateway; on its own it uses this machine's Guard.

Usage:
  kestiro guard proxy --name <server> -- <server command> [flags]

Examples:
kestiro guard proxy --name github -- npx -y @modelcontextprotocol/server-github

Flags:
      --agent string             name the agent in policies and sessions (default: from guard run, else local-agent)
      --approval-wait duration   how long a held call waits for approval (default 30s)
      --env string               where the agent runs: lab, staging or production
      --name string              the server's name, as the agent's settings call it
      --team string              the agent's team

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
