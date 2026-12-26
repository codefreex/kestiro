# kestiro health

Show this project's health score and how it is counted

```text
Start at 100. Subtract 20 for each open critical finding, 10 for each open high, 4 for each open medium and 1 for each open low. Subtract 10 when this project has never been scanned, or 5 when the last scan is older than 14 days. The score never goes below 0.

Usage:
  kestiro health [flags]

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

Part of [kestiro](kestiro.md).
