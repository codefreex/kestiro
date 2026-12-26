# kestiro incident note

Add an entry to the timeline

```text
Add an entry to the timeline

Usage:
  kestiro incident note <incident> <text> [flags]

Flags:
      --by string       who wrote it (default: your user name)
      --kind string     note, detection, containment, evidence or communication (default "note")
      --source string   where the entry comes from (person, guard, recovery, monitoring) (default "person")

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
