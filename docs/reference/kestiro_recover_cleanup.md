# kestiro recover cleanup

Remove change history past the undo window now, or show when that last happened

```text
Remove change history past the undo window now, or show when that last happened

Usage:
  kestiro recover cleanup [flags]

Flags:
      --status   only show when old history was last removed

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

Part of [kestiro recover](kestiro_recover.md).
