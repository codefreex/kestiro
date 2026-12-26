# kestiro runtime wrong-alarms

Mark wrong alarms, and see when a layer returns to record only

```text
When a protection layer stops ordinary use too often, Kestiro sets it back to
Monitor (record only) by itself and tells you. Each layer has a limit: a number
of wrong alarms, or a share of what it stopped.

Only two things count as a wrong alarm: a record that a person marked, and an
ordinary-use test of Kestiro that was stopped. Many blocks alone never count, so
an attacker cannot switch protection off by causing them.

Usage:
  kestiro runtime wrong-alarms [flags]
  kestiro runtime wrong-alarms [command]

Examples:
  kestiro runtime wrong-alarms
  kestiro runtime wrong-alarms mark evt_1a2b3c --note "Our own search page"
  kestiro runtime wrong-alarms limit edge --count 10 --hours 48

Available Commands:
  limit       Set how many wrong alarms a layer may have
  mark        Mark a record as a wrong alarm
  unmark      Take a mark back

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

Use "kestiro runtime wrong-alarms [command] --help" for more information about a command.
```

Part of [kestiro runtime](kestiro_runtime.md).

## Commands

- [kestiro runtime wrong-alarms limit](kestiro_runtime_wrong-alarms_limit.md): Set how many wrong alarms a layer may have
- [kestiro runtime wrong-alarms mark](kestiro_runtime_wrong-alarms_mark.md): Mark a record as a wrong alarm
- [kestiro runtime wrong-alarms unmark](kestiro_runtime_wrong-alarms_unmark.md): Take a mark back
