# kestiro incident rules

Set which reporting rules apply to an incident

```text
Rules: cert-in, cra, cra-incident, dora, gdpr, nis2, sec-8k. Run kestiro incident clocks with no incident to see what each covers.

Usage:
  kestiro incident rules <incident> <rule,...> [flags]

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
