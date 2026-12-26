# kestiro repairs apply

Write an approved repair

```text
Writes the steps that Kestiro can do, after a person approved exactly this plan. A row that changed since the plan was made is left alone. Steps for a person stay open until you close them with kestiro repairs done.

Usage:
  kestiro repairs apply <repair> [flags]

Flags:
      --approval string   an approved request id
      --approve           approve it yourself (needs an interactive terminal)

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

Part of [kestiro repairs](kestiro_repairs.md).
