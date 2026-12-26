# kestiro recover preview

Show what a recovery would restore, keep and change (writes nothing)

```text
Show what a recovery would restore, keep and change (writes nothing)

Usage:
  kestiro recover preview <session>... [flags]

Flags:
      --choose stringArray   choice for a row: ROW=keep|original|agent|skip, for example orders/17=original (repeatable)
      --rows                 list every row
      --source string        only this captured database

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

Part of [kestiro recover](kestiro_recover.md).
