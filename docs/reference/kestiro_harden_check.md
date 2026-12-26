# kestiro harden check

Check this machine against the baseline (changes nothing)

```text
Check this machine against the baseline (changes nothing)

Usage:
  kestiro harden check [flags]

Flags:
      --all              also show the items that are in order or not used here
      --fail-on string   exit with code 1 if an item at this severity or above fails (critical, high, medium, low)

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

Part of [kestiro harden](kestiro_harden.md).
