# kestiro extensions add

Install an extension from a pinned commit or a folder (off and unreviewed)

```text
Install an extension from a pinned commit or a folder (off and unreviewed)

Usage:
  kestiro extensions add [folder | https-repository] [flags]

Flags:
      --commit string   the full commit to pin, 40 or 64 characters (required with --git)
      --git string      https address of a git repository
      --path string     a folder on this machine
      --subdir string   folder inside the repository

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
