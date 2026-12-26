# kestiro guard policy show

Show the policy Guard is using

```text
Without a file, show the central and local policies Guard would load now, whether each is signed,
and the mode each one really runs in. With a file, show that file.

Usage:
  kestiro guard policy show [file] [flags]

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

Part of [kestiro guard policy](kestiro_guard_policy.md).
