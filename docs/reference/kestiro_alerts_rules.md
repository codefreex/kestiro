# kestiro alerts rules

Show or change quiet hours, grouping, reminders and due dates

```text
Without flags, shows the rules every channel follows.

In quiet hours only urgent alerts are sent: an action that waits for an answer, Stop agents, an
attack, an incident and the like. The rest arrives together when quiet hours end. Alerts that are
not urgent wait a moment for others, so a burst becomes one message.

Usage:
  kestiro alerts rules [flags]

Flags:
      --console-url string   address people open from an alert, when it is not this computer's own console
      --due string           days to fix a finding, for example critical=7,high=30,medium=90,low=0
      --group duration       how long alerts that are not urgent wait for others (0 sends each at once) (default 1m0s)
      --hold-urgent          hold urgent alerts back in quiet hours too; a held action is then denied without anyone having been told
      --max-per-minute int   separate messages a channel gets in a minute; the rest arrives as one (default 6)
      --no-quiet             turn quiet hours off
      --quiet string         quiet hours, for example 22:00-07:00
      --reminder duration    remind this long before the time of a held action runs out (0: no reminder) (default 5m0s)
      --timezone string      time zone of the quiet hours, for example Europe/Berlin (default: this computer's)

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

Part of [kestiro alerts](kestiro_alerts.md).
