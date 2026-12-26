# kestiro accounts setup

Show how to give Kestiro read-only access

```text
Prints the steps and the texts to copy for one kind of account, with the smallest rights that the
checks need. Nothing is changed and nothing is sent.

Usage:
  kestiro accounts setup <aws | gcp | azure | entra | google-workspace | okta | github | database> [flags]

Examples:
  kestiro accounts setup aws --account 123456789012 --samples
  kestiro accounts setup entra

Flags:
      --account string       account number, project, subscription, directory, domain or organization, to fill into the texts
      --external-id string   AWS: the external ID to fill in (default: a new one)
      --samples              also allow samples of stored files and tables, to find personal data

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
