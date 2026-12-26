# kestiro fix sync

Follow open pull requests: read their state, and merge what your rules allow

```text
Reads the state and the checks of every open pull request that Kestiro made for this project, continues what
was approved in the meantime, and merges a fix when every one of your rules is met. Merging is off until you
turn it on (kestiro fix rules). The console does the same every minute while it is open.

Usage:
  kestiro fix sync [flags]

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

Part of [kestiro fix](kestiro_fix.md).
