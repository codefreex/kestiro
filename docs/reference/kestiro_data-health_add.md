# kestiro data-health add

Check a recorded database

```text
Check a recorded database

Usage:
  kestiro data-health add <name> [flags]

Examples:
  kestiro data-health add shop --database shop-db --rule "Shipped without payment=SELECT id FROM orders WHERE shipped AND paid_at IS NULL"

Flags:
      --database string    the recorded database (kestiro recover capture)
      --every string       how often to check, or never (default "1d")
      --ignore strings     tables, or table.column, to leave out
      --rule stringArray   your own rule: "Name=SELECT ..." that returns the rows that are wrong (repeatable)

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

Part of [kestiro data-health](kestiro_data-health.md).
