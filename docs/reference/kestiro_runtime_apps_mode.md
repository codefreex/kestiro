# kestiro runtime apps mode

Set the mode of one app

```text
Set the mode of one connected app. "follow" goes back to the mode of the app layer. Settings for
a route or a kind of call (kestiro runtime mode --route, --call) still win over it.

Usage:
  kestiro runtime apps mode <name> <monitor | block | off | follow> [flags]

Examples:
  kestiro runtime apps mode shop block
  kestiro runtime apps mode shop follow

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
