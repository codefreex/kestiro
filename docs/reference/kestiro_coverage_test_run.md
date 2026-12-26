# kestiro coverage test run

Run a plan

```text
Runs the tests of a plan once, checks what noticed each one, cleans up and signs
the result. Ends with exit code 1 when a test did not go as it should.

Usage:
  kestiro coverage test run <plan> [flags]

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

Part of [kestiro coverage test](kestiro_coverage_test.md).
