# kestiro disclose test

Test a live system that a programme allows

```text
Runs harmless checks (reading only) against one address inside the scope of a programme whose permission you
confirmed. The scope is checked before the first request and for each one after it, the programme's speed
limit is kept, and each request names Kestiro.

Usage:
  kestiro disclose test <programme> <address> [flags]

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

Part of [kestiro disclose](kestiro_disclose.md).
