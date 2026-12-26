# kestiro incident file

Record that a person filed a report (Kestiro never files it)

```text
Record that a person filed a report (Kestiro never files it)

Usage:
  kestiro incident file <incident> <rule> <report> [flags]

Flags:
      --at string          when it was filed (default: now)
      --by string          name of the person who filed it (required)
      --reference string   receipt or case number from the authority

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
