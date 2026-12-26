# kestiro runtime wrong-alarms mark

Mark a record as a wrong alarm

```text
The record is the id of a runtime event (evt_...), a session and a number of a
guard record (ses_.../12), or a package that was refused (npm:name@version).

A person has to confirm in a terminal, because enough marks set a layer back to
record only. In the console the same is a button on each event.

Usage:
  kestiro runtime wrong-alarms mark <record> [flags]

Flags:
      --note string   what was really going on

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

Part of [kestiro runtime wrong-alarms](kestiro_runtime_wrong-alarms.md).
