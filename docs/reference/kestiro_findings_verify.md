# kestiro findings verify

Attach a signed proof to a finding and mark it confirmed

```text
Attach a signed proof folder to a finding. The finding becomes Confirmed only when every file in the folder
matches its signature and the signature comes from a trusted key (your local Kestiro key, keys in
~/.kestiro/keys/trusted, or --key). Otherwise nothing changes and the command exits with code 3.

Usage:
  kestiro findings verify <KST-id> --evidence <folder> [flags]

Examples:
  kestiro findings verify KST-12 --evidence ~/.kestiro/evidence/KST-12

Flags:
      --evidence string   folder holding the signed proof
      --key stringArray   also trust this Ed25519 public key (base64, or a file holding it); repeatable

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

Part of [kestiro findings](kestiro_findings.md).
