# kestiro coverage test tools add

Add a tool by the log file it writes

```text
Add a tool by the log file it writes

Usage:
  kestiro coverage test tools add <name> [flags]

Examples:
  kestiro coverage test tools add "Falco" --log /var/log/falco.json

Flags:
      --log string             log file the tool writes
      --stopped-word strings   word in a log line that says the tool stopped the action
      --tests strings          tests the tool should notice (default: the tests on this computer)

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

Part of [kestiro coverage test tools](kestiro_coverage_test_tools.md).
