# kestiro guard kill

Stop agents now

```text
Stop one agent, a team, or every agent. Running Guard gateways refuse every new tool call from the
stopped agents within a second. Calls already running may finish; --hard asks gateways to close open
connections as well. The stop stays until someone resumes it with a reason (kestiro guard resume).
Every stop is recorded.

Usage:
  kestiro guard kill (--agent <name> | --team <name> | --all) [flags]

Examples:
  kestiro guard kill --agent billing-bot --reason "refunds look wrong"
  kestiro guard kill --all --hard

Flags:
      --agent string    stop one agent
      --all             stop every agent on this machine
      --hard            also close connections that are open now
      --reason string   why (recorded)
      --team string     stop every agent in a team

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
