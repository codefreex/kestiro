# kestiro recover store resume

Continue a store recovery that stopped because the store did not answer

```text
Sends the remaining steps of an approved recovery. Steps the store already confirmed are not sent again.

Usage:
  kestiro recover store resume <name> <recovery> [flags]

Flags:
      --agent string   the agent's name, used in the suggested Guard rule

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
