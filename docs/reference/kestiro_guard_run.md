# kestiro guard run

Start an agent with every tool call checked and recorded by Guard

```text
Starts your agent with its MCP servers routed through Guard. Every tool call is checked against your
policy, can wait for a person's approval, and is recorded in a session you can verify and replay.

Kestiro finds the agent's MCP settings (Claude Code, Cursor, Gemini CLI, VS Code, Windsurf, opencode, Copilot
CLI), routes each server for the length of the run and puts the files back exactly as they were when the
agent exits. Name other files with --config. For agents that take a settings file, write {mcp_config} in
an argument and Kestiro passes one routed file instead of changing yours.

Programs that use the Kestiro SDKs find the gateway through KESTIRO_GUARD_URL and KESTIRO_GUARD_TOKEN. With
--postgres, database access goes through Guard too (PGHOST, PGPORT and a matching DATABASE_URL point at it;
an sslmode that insists on encryption becomes prefer for that hop on this machine). With --mysql, the same
is done for MySQL and MariaDB (MYSQL_HOST, MYSQL_TCP_PORT and a matching DATABASE_URL).

If a run is cut off, the next run puts the files back, or run: kestiro guard run --restore

Usage:
  kestiro guard run [flags] -- <agent command>

Examples:
kestiro guard run -- claude
  kestiro guard run --agent billing-bot --postgres db.internal:5432 -- python agent.py
  kestiro guard run --agent billing-bot --mysql db.internal:3306 -- php artisan agent:work
  kestiro guard run -- claude --mcp-config {mcp_config} --strict-mcp-config

Flags:
      --agent string             name the agent in policies and sessions (default: from the command)
      --approval-wait duration   how long a held call waits for approval before the agent is told to retry (default 30s)
      --config stringArray       MCP settings file to route (repeatable; default: the agent's own)
      --env string               where the agent runs: lab, staging or production
      --mysql string             also guard a MySQL or MariaDB server (host:port)
      --mysql-tls string         encryption to the MySQL or MariaDB server: disable, prefer, require or verify-full (default "prefer")
      --postgres string          also guard a PostgreSQL server (host:port)
      --postgres-tls string      encryption to the PostgreSQL server: disable, prefer, require or verify-full (default "prefer")
      --restore                  put back MCP settings left routed by a run that was cut off, then exit
      --store string             also guard a WooCommerce or Shopify store saved with kestiro recover store add
      --team string              the agent's team, for team policies and team stops

Global Flags:
      --budget float     spending cap for this command in USD (default 5)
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
