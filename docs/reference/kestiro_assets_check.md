# kestiro assets check

Show whether a target may be tested, and where traffic would go

```text
Run the same scope check every live test runs: the target must belong to
a verified asset, proven within 30 days, and its address must be allowed.
The address is looked up once and fixed for the test.

Usage:
  kestiro assets check <target> [flags]

Examples:
  kestiro assets check https://staging.example.com/login
  kestiro assets check www.example.com --i-own-this-production-system --recheck

Flags:
      --env string                     environment you intend to test (lab, staging or production)
      --i-own-this-production-system   confirm you own this production system
      --recheck                        check the DNS record or file again now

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
