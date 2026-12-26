# kestiro evidence keys publish

Print your public keys as a list others can check your proof with

```text
Print your public keys, and the ones you revoked, as a JSON list. Put it on your
site as /.well-known/kestiro-evidence-keys.json; other people then run
kestiro evidence keys import https://your-site/.well-known/kestiro-evidence-keys.json

Usage:
  kestiro evidence keys publish [flags]

Flags:
      --owner string   whose keys these are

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
