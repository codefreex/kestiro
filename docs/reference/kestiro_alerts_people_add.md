# kestiro alerts people add

Add or change an approver

```text
Add or change an approver

Usage:
  kestiro alerts people add <name> [flags]

Flags:
      --email string          address that gets held actions
      --role strings          role the person holds, as policies name it (repeat)
      --slack-member string   Slack member id (U...; in Slack: profile, Copy member ID)
      --slack-team string     Slack team id (T...)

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

Part of [kestiro alerts people](kestiro_alerts_people.md).
