# kestiro rollout undo

Make the old version live again

```text
Make the version live again that was there before a rollout. Without an id it
takes the newest rollout.

When another version has gone live since then, nothing is changed unless you
add --force. This works while everything is stopped (Stop agents), because you
do it yourself.

Usage:
  kestiro rollout undo [id] [flags]

Flags:
      --force   go back although something else is live now, or although the rollout seems to run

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

Part of [kestiro rollout](kestiro_rollout.md).
