# kestiro accounts suppliers breach

Record a break-in at a supplier and list every right to take away

```text
Every right that the supplier still has becomes a finding, with the step that takes it away.

Usage:
  kestiro accounts suppliers breach <supplier> [flags]

Examples:
  kestiro accounts suppliers breach "Example Analytics" --happened 2026-12-01 --url https://example.com/notice

Flags:
      --detail string     what is known
      --domain string     the supplier's domain, to find its access under other names
      --happened string   when it happened, as 2026-12-01
      --title string      short title
      --url string        where it is described (https://...)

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

Part of [kestiro accounts suppliers](kestiro_accounts_suppliers.md).
