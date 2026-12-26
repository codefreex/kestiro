# kestiro coverage test schedule

Run protection tests again and again

```text
A schedule repeats the tests of a plan. It runs while the console, or another
Kestiro program that stays open, is running; or let your own scheduler call
kestiro coverage test schedule run. When a layer that worked before is switched
off or no longer running, its tests become findings. The same goes for a layer
that never ran here, if you named its tests with --tests when you made the plan.

Usage:
  kestiro coverage test schedule [flags]
  kestiro coverage test schedule [command]

Available Commands:
  add         Repeat the tests of a plan
  remove      Remove a schedule
  run         Run every schedule that is due now, once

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

Use "kestiro coverage test schedule [command] --help" for more information about a command.
```

Part of [kestiro coverage test](kestiro_coverage_test.md).

## Commands

- [kestiro coverage test schedule add](kestiro_coverage_test_schedule_add.md): Repeat the tests of a plan
- [kestiro coverage test schedule remove](kestiro_coverage_test_schedule_remove.md): Remove a schedule
- [kestiro coverage test schedule run](kestiro_coverage_test_schedule_run.md): Run every schedule that is due now, once
