# kestiro runtime apps remove

Disconnect an app or a log source

```text
Disconnect an app or a log source. Its key stops working at once. The app itself goes on running with its last settings.

Usage:
  kestiro runtime apps remove <name> [flags]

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

Part of [kestiro runtime apps](kestiro_runtime_apps.md).
