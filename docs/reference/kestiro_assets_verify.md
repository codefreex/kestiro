# kestiro assets verify

Prove ownership of an asset (DNS record, website file or cloud role)

```text
Check the DNS TXT record or website file for an asset, or the read-only role in your
cloud account. A cloud account is proven with the role that kestiro accounts connect
uses, and a server or web address inside a proven account needs no record of its own.
A proof stays valid for 30 days. If the proof is gone, the asset is marked unverified
and testing it is blocked until you verify again. Use --all to re-check every asset.

Usage:
  kestiro assets verify [asset] [flags]

Examples:
  kestiro assets verify staging.example.com
  kestiro assets verify example.com --method dns
  kestiro assets verify aws:123456789012
  kestiro assets verify --all

Flags:
      --all             verify every registered asset
      --method string   auto, dns, file or cloud (default "auto")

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

Part of [kestiro assets](kestiro_assets.md).
