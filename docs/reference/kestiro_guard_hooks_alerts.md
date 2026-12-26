# kestiro guard hooks alerts

Show problems the hooks ran into (Guard unavailable, unreadable input)

```text
Show problems the hooks ran into (Guard unavailable, unreadable input)

Usage:
  kestiro guard hooks alerts [flags]

Flags:
      --limit int   how many to show (default 20)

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

Part of [kestiro guard hooks](kestiro_guard_hooks.md).
