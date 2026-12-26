# kestiro runtime wrong-alarms limit

Set how many wrong alarms a layer may have

```text
Layers: edge, app, host, agents, packages. Options you leave out keep their value.

Usage:
  kestiro runtime wrong-alarms limit <layer> [flags]

Flags:
      --at-least int    use the share only when at least this many were stopped
      --count int       wrong alarms in the time window
      --hours int       time window
      --off             never set this layer back by itself
      --percent float   or this share of everything the layer stopped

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

Part of [kestiro runtime wrong-alarms](kestiro_runtime_wrong-alarms.md).
