# kestiro incident open

Open an incident and start its reporting clocks

```text
Open an incident and start its reporting clocks

Usage:
  kestiro incident open <title> [flags]

Flags:
      --aware-at string   when your organization became aware (default: now)
      --by string         who is opening it (default: your user name)
      --note string       first note for the timeline
      --rules strings     reporting rules that apply: cert-in, cra, cra-incident, dora, gdpr, nis2, sec-8k
      --severity string   critical, high, medium or low (default "high")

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
