# kestiro assets add

Register an asset you own

```text
Register an asset. It cannot be tested until you prove ownership with
kestiro assets verify.

The kind is guessed from what you type (example.com is a domain,
https://host is a host, https://host/path is a web address, aws:123456789012
is a cloud account); use --kind to choose. The environment defaults to
production, which only allows non-destructive checks.

Usage:
  kestiro assets add <domain | host | web address | cloud account> [flags]

Examples:
  kestiro assets add example.com --env production
  kestiro assets add https://staging.example.com/app --env staging
  kestiro assets add http://localhost:3000 --env lab

Flags:
      --env string    lab, staging or production (default production)
      --kind string   domain, host, url, cloud_account, db, store or agent (default: guessed)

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
