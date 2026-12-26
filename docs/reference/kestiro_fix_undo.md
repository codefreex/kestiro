# kestiro fix undo

Take a fix back: close its pull request, or open one that reverts it

```text
Takes a fix back, whatever happened to it so far. A fix on a local branch loses the branch. An open pull
request is closed. A merged fix gets a new pull request that puts only the fixed lines back; you merge it
yourself. The finding is open again afterwards.

Usage:
  kestiro fix undo <finding or fix> [flags]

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
