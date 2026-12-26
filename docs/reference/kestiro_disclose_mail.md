# kestiro disclose mail

Choose the mail channel for reports to vendors

```text
Without a mail channel, a report to a vendor is written to a file that you send from your own mail program.

Usage:
  kestiro disclose mail <channel|off> [flags]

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

Part of [kestiro disclose](kestiro_disclose.md).
