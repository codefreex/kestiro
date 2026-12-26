# kestiro recover undo

Undo a recovery, returning every row it changed to exactly how it was

```text
Puts back the snapshot taken before the recovery. It refuses if any of those rows changed after the
recovery (so later work is never overwritten) or if the undo window has ended.

Usage:
  kestiro recover undo <recovery> (--approve | --approval <request>) [flags]

Flags:
      --approval string   an approved request id
      --approve           approve the undo yourself (needs an interactive terminal)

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

Part of [kestiro recover](kestiro_recover.md).
