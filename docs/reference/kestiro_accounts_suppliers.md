# kestiro accounts suppliers

Show what other companies and their apps may do in your accounts

```text
Lists every other company that has access to a connected account: apps, tokens, roles and guests, what each
may do, when it was last used and when it ends. Suppliers with a known break-in come first.

Usage:
  kestiro accounts suppliers [flags]
  kestiro accounts suppliers [command]

Examples:
  kestiro accounts suppliers
  kestiro accounts suppliers --changes
  kestiro accounts suppliers breach "Example Analytics" --happened 2026-12-01

Available Commands:
  breach      Record a break-in at a supplier and list every right to take away
  close       Say that a break-in was dealt with
  name        Say who is behind an unknown name or number
  news        Compare the public list of known break-ins with your suppliers

Flags:
      --changes   show what was added, changed and taken away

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

Use "kestiro accounts suppliers [command] --help" for more information about a command.
```

Part of [kestiro accounts](kestiro_accounts.md).

## Commands

- [kestiro accounts suppliers breach](kestiro_accounts_suppliers_breach.md): Record a break-in at a supplier and list every right to take away
- [kestiro accounts suppliers close](kestiro_accounts_suppliers_close.md): Say that a break-in was dealt with
- [kestiro accounts suppliers name](kestiro_accounts_suppliers_name.md): Say who is behind an unknown name or number
- [kestiro accounts suppliers news](kestiro_accounts_suppliers_news.md): Compare the public list of known break-ins with your suppliers
