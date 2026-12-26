# kestiro evidence keys rotate

Make a new signing key

```text
Make a new signing key. Proof signed with the old key stays valid.

If someone else may have the old key, add --compromised: the old key is then
revoked, and proof signed with it is no longer valid. Run the checks again to
sign new proof.

Usage:
  kestiro evidence keys rotate [flags]

Flags:
      --compromised   someone else may have the old key: revoke it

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
