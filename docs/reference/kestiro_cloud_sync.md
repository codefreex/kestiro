# kestiro cloud sync

Apply stops and policies from Kestiro Cloud to this machine now

```text
Reads the stops that are active in Kestiro Cloud for this machine and applies them to the local Guard,
so running gateways and hooks refuse new actions. When a stop is lifted in Cloud, the matching stop here
is lifted too. Stops someone made on this machine are never lifted by Cloud. Your organization's signed
policies are read and checked as well; older, changed or unsigned ones are refused.

A linked machine does this by itself (see kestiro cloud follow). With --watch this command keeps checking
stops (every 2 seconds by default) until you press Ctrl+C. Needs a linked machine (kestiro cloud link).

Usage:
  kestiro cloud sync [flags]

Examples:
  kestiro cloud sync
  kestiro cloud sync --watch

Flags:
      --every duration   how often --watch checks (default 2s)
      --watch            keep checking until Ctrl+C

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

Part of [kestiro cloud](kestiro_cloud.md).
