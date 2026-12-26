# kestiro models test

Check that providers answer; with provider:model, send a tiny test prompt

```text
Without arguments, checks every provider your settings use by listing its
models. This spends nothing.

With provider:model, sends one short prompt through the full path (privacy
redaction, budget, retries) and shows the answer time, tokens and cost.
Use --plan to see the cost estimate without sending anything.

Usage:
  kestiro models test [provider | provider:model] [flags]

Flags:
      --plan   show the cost estimate and send nothing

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

Part of [kestiro models](kestiro_models.md).
