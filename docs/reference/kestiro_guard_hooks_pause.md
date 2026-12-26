# kestiro guard hooks pause

Stop checking for a while (at most 24 hours); it resumes by itself

```text
Pausing is recorded with your name and reason. The kill switch still stops agents while paused.

Usage:
  kestiro guard hooks pause [flags]

Flags:
      --for duration    how long to pause, e.g. 30m or 2h (default 1h0m0s)
      --reason string   why (recorded)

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

Part of [kestiro guard hooks](kestiro_guard_hooks.md).
