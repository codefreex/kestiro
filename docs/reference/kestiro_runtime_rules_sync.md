# kestiro runtime rules sync

Add rules for confirmed findings and remove rules whose finding is fixed

```text
Bring temporary block rules in step with the project's findings: every confirmed open finding that
a request rule can stop gets one, and rules whose finding is fixed, accepted or not reproduced are
removed. A running proxy does this every 30 seconds by itself.

Usage:
  kestiro runtime rules sync [flags]

Flags:
      --mode string   mode for new rules: monitor or block (default "block")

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

Part of [kestiro runtime rules](kestiro_runtime_rules.md).
