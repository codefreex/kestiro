# kestiro extensions update

Move a git extension to another pinned commit and show what changed

```text
Move a git extension to another pinned commit and show what changed

Usage:
  kestiro extensions update <id> [flags]

Flags:
      --commit string   the full commit to move to (40 or 64 characters)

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

Part of [kestiro extensions](kestiro_extensions.md).
