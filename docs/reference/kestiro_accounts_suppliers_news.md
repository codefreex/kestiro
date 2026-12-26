# kestiro accounts suppliers news

Compare the public list of known break-ins with your suppliers

```text
Reads the public list of Have I Been Pwned (haveibeenpwned.com, CC BY 4.0) and keeps the entries about
companies that have access to your accounts. The whole list is read and compared on this computer, so nobody
learns who your suppliers are.

Usage:
  kestiro accounts suppliers news [flags]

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
