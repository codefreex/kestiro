# kestiro recover verify

Check that change recording works, or that a recovery still holds

```text
Check that change recording works, or that a recovery still holds

Usage:
  kestiro recover verify [<recovery>] [flags]

Flags:
      --source string   only this captured database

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
