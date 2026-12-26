# kestiro recover held approve

Allow one held schema change or truncate to run once

```text
Allow one held schema change or truncate to run once

Usage:
  kestiro recover held approve <code> [flags]

Flags:
      --for string      how long the approval stays valid (at most 24h) (default "15m")
      --source string   the captured database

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

Part of [kestiro recover held](kestiro_recover_held.md).
