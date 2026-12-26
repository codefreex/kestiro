# kestiro evidence keys revoke

Stop accepting proof signed with a key

```text
Stop accepting proof signed with a key

Usage:
  kestiro evidence keys revoke <key id> [flags]

Flags:
      --reason string   why, shown when proof signed with it is checked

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

Part of [kestiro evidence keys](kestiro_evidence_keys.md).
