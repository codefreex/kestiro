# kestiro incident milestone

Record when a key moment happened (starts the clocks that depend on it)

```text
Record when a key moment happened (starts the clocks that depend on it)

Usage:
  kestiro incident milestone <incident> <awareness|classified_major|materiality_determined|contained|fix_available|resolved> [flags]

Flags:
      --at string   when it happened (default: now)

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

Part of [kestiro incident](kestiro_incident.md).
