# kestiro fuzz crashes

List fuzz runs and their crashes, or copy crash inputs into the project's test corpus

```text
Without an ID, lists the fuzz runs of this project, newest first. With a run ID, shows its crashes.
--to-corpus copies that run's crash inputs into the project so they become regression tests: Go inputs
go to testdata/fuzz/<FuzzName>/ next to the fuzz test, C and C++ inputs to a corpus folder next to the
harness.

Usage:
  kestiro fuzz crashes [run-id] [flags]

Examples:
  kestiro fuzz crashes
  kestiro fuzz crashes fzr_0a1b2c --to-corpus

Flags:
      --to-corpus   copy the run's crash inputs into the project as regression inputs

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

Part of [kestiro fuzz](kestiro_fuzz.md).
