# kestiro harden undo

Put back what kestiro harden apply changed

```text
Undo the most recent hardening changes (or the change set you name),
newest first. A file or setting that was changed after Kestiro changed it is left alone
unless --force is given. Use --list to see past change sets.

Usage:
  kestiro harden undo [change-set id] [flags]

Flags:
      --force   restore the old state even if something was changed since
      --list    list past change sets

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

Part of [kestiro harden](kestiro_harden.md).
