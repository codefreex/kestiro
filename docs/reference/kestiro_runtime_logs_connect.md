# kestiro runtime logs connect

Create a key for a sender of live logs and traces

```text
Create a key for a sender of live logs and traces

Usage:
  kestiro runtime logs connect <name> [flags]

Examples:
  kestiro runtime logs connect otel-collector
  kestiro runtime logs connect aws-production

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

Part of [kestiro runtime logs](kestiro_runtime_logs.md).
