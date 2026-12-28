# kestiro guard tokens create

Create an access token for an agent

```text
Create an access token for an agent

Usage:
  kestiro guard tokens create --agent <name> [flags]

Examples:
  kestiro guard tokens create --agent billing-bot
  kestiro guard tokens create --agent night-job --expires 7d

Flags:
      --agent string     the agent the token speaks for
      --env string       where the agent runs: lab, staging or production
      --expires string   when the token stops working: a period (30d, 6w) or a date (2027-01-31) (default "30d")
      --label string     a note to tell tokens apart
      --team string      the agent's team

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

Part of [kestiro guard tokens](kestiro_guard_tokens.md).
