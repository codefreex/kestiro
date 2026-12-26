# kestiro disclose draft

Show a draft as it would be sent, or change it

```text
Shows the exact text that would go out and what still keeps it from being sent. With a flag, changes that part
first; give @file to read a longer text from a file. The severity cannot be raised above what the evidence
supports.

Usage:
  kestiro disclose draft <report> [flags]

Flags:
      --channel string    how it is sent: api, advisory, email or form
      --cvss string       CVSS 4.0 vector
      --fix string        new text about the fix
      --impact string     new impact
      --severity string   low, medium, high or critical
      --steps string      new steps
      --summary string    new summary
      --title string      new title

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
