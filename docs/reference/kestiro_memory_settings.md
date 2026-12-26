# kestiro memory settings

Show or change fix memory settings

```text
Shows the fix memory settings, or changes them:

  --enabled on|off                 learn from fixes and use what was learned
  --share-across-projects on|off   let your other projects (same organization) use this memory
  --candidates N                   similar entries considered before re-ranking (default 10)
  --inject N                       entries shown to the fixing model (default 3; 0 shows none)
  --retire-after N                 failed reuses before an entry is retired (default 5)

Usage:
  kestiro memory settings [flags]

Flags:
      --candidates int                 similar entries considered before re-ranking
      --enabled string                 on or off
      --inject int                     entries shown to the fixing model
      --retire-after int               failed reuses before an entry is retired
      --share-across-projects string   on or off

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

Part of [kestiro memory](kestiro_memory.md).
