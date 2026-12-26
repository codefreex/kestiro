# kestiro incident draft

Write a draft notice for a person to review and file

```text
Write a draft notice for a person to review and file

Usage:
  kestiro incident draft <incident> <rule> <report> [flags]

Flags:
  -o, --out string   write the draft to this file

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
