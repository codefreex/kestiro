# kestiro early-warning add

Watch a folder or a storage

```text
Watch a folder or a storage

Usage:
  kestiro early-warning add <name> [flags]

Examples:
  kestiro early-warning add documents --folder /srv/documents --action hold
  kestiro early-warning add uploads --storage uploads-bucket

Flags:
      --action string    alert tells people and asks; hold also stops every agent at once (default "alert")
      --device string    this computer's device ID in CrowdStrike, to cut it off after a person agreed
      --files int        how many files must turn unreadable within ten minutes (default 10)
      --folder string    the folder to watch
      --plan string      a response plan, approved beforehand, that runs instead of asking
      --prefix string    only what starts with this, in storage
      --storage string   the recorded storage to watch (kestiro recover store add)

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

Part of [kestiro early-warning](kestiro_early-warning.md).
