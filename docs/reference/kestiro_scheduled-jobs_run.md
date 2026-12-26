# kestiro scheduled-jobs run

Run a reviewed job once, here and now, and follow it

```text
Run a reviewed job once, here and now, and follow it

Usage:
  kestiro scheduled-jobs run <id> [flags]

Flags:
      --approval-timeout duration   how long to wait for an approval before it is denied (default 10m0s)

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

Part of [kestiro scheduled-jobs](kestiro_scheduled-jobs.md).
