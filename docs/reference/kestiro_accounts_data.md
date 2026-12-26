# kestiro accounts data

Show where personal data and secrets are, and who can reach them

```text
Lists the storage and tables in which the last checks found personal data, card numbers or secrets, with
the people, programs and agents that can reach each place. Kestiro looks at samples and keeps no copy; the
examples are masked. Turn it on for an account with kestiro accounts connect and --samples.

Usage:
  kestiro accounts data [flags]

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

Part of [kestiro accounts](kestiro_accounts.md).
