# kestiro threads resume

Continue a thread with a follow-up message, or retry it after a failure

```text
Continue a thread with a follow-up message, or retry it after a failure

Usage:
  kestiro threads resume <thread-id> [message] [flags]

Flags:
      --approval-timeout duration   how long an approval waits before it is denied (default 10m0s)
      --format string               output: text, json or ndjson (default "text")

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

Part of [kestiro threads](kestiro_threads.md).
