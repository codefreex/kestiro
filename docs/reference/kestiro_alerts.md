# kestiro alerts

Choose who is told, where, about what and when

```text
Kestiro tells people when an agent waits for an answer, and about serious findings, urgent
advisories, attacks, incidents, budgets and scheduled jobs. Alerts go to Slack, Microsoft Teams,
Discord, email, a signed webhook, PagerDuty and this computer. Choose for each channel what it
gets, set quiet hours, and send a test.

An alert about a held action says what the agent wants to do, the risk and the time left, and is
repeated before the time runs out. Nobody answering means denied. Alerts never contain secrets.

With a Slack app (not only a webhook) people on the list of approvers can approve, deny and use
Stop agents from Slack. Actions that need a confirmation on a registered device can be denied in
Slack, but not approved.

Kestiro sends alerts while kestiro ui or kestiro alerts run is running, and starts a small helper
in the background when a hook or a command has something to say.

Usage:
  kestiro alerts [flags]
  kestiro alerts [command]

Examples:
  kestiro alerts add slack
  kestiro alerts add slack-app --slack-channel "#security"
  kestiro alerts add email --host smtp.example.com --from kestiro@example.com --to security@example.com
  kestiro alerts add pagerduty --only approvals,incidents
  kestiro alerts test slack
  kestiro alerts rules --quiet 22:00-07:00 --timezone Europe/Berlin

Available Commands:
  add         Add a channel for alerts
  list        List the alert channels
  people      Who is told about held actions, and which Slack member is which approver
  remove      Remove a channel and its secrets
  rules       Show or change quiet hours, grouping, reminders and due dates
  run         Send alerts until you stop it, without the console
  sent        Show the alerts that were sent, or could not be
  set         Change a channel
  test        Send a test alert to one channel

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

Use "kestiro alerts [command] --help" for more information about a command.
```

Part of [kestiro](kestiro.md).

## Commands

- [kestiro alerts add](kestiro_alerts_add.md): Add a channel for alerts
- [kestiro alerts list](kestiro_alerts_list.md): List the alert channels
- [kestiro alerts people](kestiro_alerts_people.md): Who is told about held actions, and which Slack member is which approver
- [kestiro alerts remove](kestiro_alerts_remove.md): Remove a channel and its secrets
- [kestiro alerts rules](kestiro_alerts_rules.md): Show or change quiet hours, grouping, reminders and due dates
- [kestiro alerts run](kestiro_alerts_run.md): Send alerts until you stop it, without the console
- [kestiro alerts sent](kestiro_alerts_sent.md): Show the alerts that were sent, or could not be
- [kestiro alerts set](kestiro_alerts_set.md): Change a channel
- [kestiro alerts test](kestiro_alerts_test.md): Send a test alert to one channel
