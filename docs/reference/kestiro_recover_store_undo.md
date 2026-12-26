# kestiro recover store undo

Undo a store recovery

```text
Reverses every step of a completed store recovery. It refuses if any object the recovery wrote
changed after it (so later work is never overwritten) or if the undo window has ended.

Usage:
  kestiro recover store undo <name> <recovery> (--approve | --approval <request>) [flags]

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

Part of [kestiro recover store](kestiro_recover_store.md).
