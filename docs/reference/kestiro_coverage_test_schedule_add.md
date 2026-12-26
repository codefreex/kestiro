# kestiro coverage test schedule add

Repeat the tests of a plan

```text
Repeat the tests of a plan

Usage:
  kestiro coverage test schedule add <plan> [flags]

Examples:
  kestiro coverage test schedule add plan_1a2b3c --every 24h --name "Every night"

Flags:
      --every duration   time between runs, from 15m to 31 days (default 24h0m0s)
      --name string      name of the schedule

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

Part of [kestiro coverage test schedule](kestiro_coverage_test_schedule.md).
