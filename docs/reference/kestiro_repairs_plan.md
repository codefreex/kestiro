# kestiro repairs plan

Choose how to put things right; nothing is written yet

```text
Choose how to put things right; nothing is written yet

Usage:
  kestiro repairs plan <name> [flags]

Examples:
  kestiro reconcile show shop
  kestiro repairs plan shop --choose no_order:pi_123=create

Flags:
      --choose stringArray   CASE=WAY from the last result (repeatable)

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

Part of [kestiro repairs](kestiro_repairs.md).
