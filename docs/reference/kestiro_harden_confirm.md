# kestiro harden confirm

Keep changes to SSH or the firewall after logging in again

```text
Changes to SSH, the firewall and remote login that you make over SSH are taken
back by themselves unless you confirm them. Open a new connection to the
machine after the change and run this command there, outside tmux and screen:
that shows that you can still log in.

Usage:
  kestiro harden confirm [change-set id] [flags]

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
