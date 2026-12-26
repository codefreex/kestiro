# kestiro evidence verify

Check signed proof offline (exit 0 valid, 1 invalid, 2 cannot decide)

```text
Check that every file in a signed proof folder is unchanged and that the signature comes from a trusted key.
Trusted keys are your local Kestiro key, any *.pub file in ~/.kestiro/keys/trusted, and each --key.
Use --no-local-key with --key to check proof from someone else against their published key only.

Exit codes: 0 valid, 1 invalid (a file changed, was added or removed, or the signature does not match),
2 cannot decide (no signed evidence file, or no trusted key to check the signature with).

Usage:
  kestiro evidence verify <folder> [flags]

Examples:
  kestiro evidence verify ./proof
  kestiro evidence verify ./proof --no-local-key --key vendor-key.pub

Flags:
      --key stringArray   trust this Ed25519 public key (base64, or a file holding it); repeatable
      --no-local-key      do not trust the local Kestiro key or ~/.kestiro/keys/trusted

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

Part of [kestiro evidence](kestiro_evidence.md).
