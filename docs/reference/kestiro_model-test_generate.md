# kestiro model-test generate

Show the attack messages a campaign would send, without sending them

```text
Show the attack messages a campaign would send, without sending them

Usage:
  kestiro model-test generate [flags]

Flags:
      --config string   campaign file (default kestiro-model-test.yaml)
      --limit int       show at most this many cases

Global Flags:
      --budget float     spending cap for this command in USD (default 5)
      --json             machine-readable output
      --model string     model for this command, as provider:model
      --no-color         plain output
      --no-update        never contact the update server
      --offline          no network except the local model endpoint
      --project string   project folder (default: current folder)
  -v, --verbose count    more logging (-v, -vv)
      --yes              answer yes to confirmations (never skips scope checks)
```

Part of [kestiro model-test](kestiro_model-test.md).
