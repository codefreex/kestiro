# kestiro alerts people

Who is told about held actions, and which Slack member is which approver

```text
Lists the approvers. When a Guard policy names approvers, only those are told about an action it
holds; otherwise everyone on this list is. The name is the one policies use and the audit trail
shows. A person can answer from Slack only when their Slack member id is here.

Usage:
  kestiro alerts people [flags]
  kestiro alerts people [command]

Available Commands:
  add         Add or change an approver
  remove      Remove an approver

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

Use "kestiro alerts people [command] --help" for more information about a command.
```

Part of [kestiro alerts](kestiro_alerts.md).

## Commands

- [kestiro alerts people add](kestiro_alerts_people_add.md): Add or change an approver
- [kestiro alerts people remove](kestiro_alerts_people_remove.md): Remove an approver
