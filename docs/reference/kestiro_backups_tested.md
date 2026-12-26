# kestiro backups tested

Write down a restore that you did yourself

```text
For backups that Kestiro cannot restore by itself, such as those of a cloud provider: restore one, look at it, and write down how long it took.

Usage:
  kestiro backups tested <name> --minutes <n> [flags]

Flags:
      --failed          the restore did not work
      --minutes float   how long it took from the start to a working system
      --note string     what was restored and how it was checked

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

Part of [kestiro backups](kestiro_backups.md).
