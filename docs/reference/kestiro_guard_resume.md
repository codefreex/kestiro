# kestiro guard resume

Let stopped agents run again

```text
Lift a stop. A reason is required and recorded with your name. Resuming one agent does not lift a
team stop or a stop of all agents that also covers it. Resuming needs an interactive terminal and your
confirmation passphrase (kestiro guard devices), so an agent running commands for you cannot lift a stop itself.

Usage:
  kestiro guard resume (--agent <name> | --team <name> | --all) --reason <why> [flags]

Examples:
  kestiro guard resume --agent billing-bot --reason "refund rule fixed and tested"

Flags:
      --agent string    resume one agent
      --all             resume every agent on this machine
      --reason string   why it is safe to resume (required, recorded)
      --team string     resume every agent in a team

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
