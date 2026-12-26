# kestiro runtime events

Show recorded attacks and alerts

```text
Show what runtime monitoring recorded: blocked and recorded requests, tripwire touches, host
alerts and detections from logs. With --follow, new events are shown as they arrive from every
proxy, sensor and log import using this machine's database.

Usage:
  kestiro runtime events [flags]

Examples:
  kestiro runtime events
  kestiro runtime events --follow
  kestiro runtime events --category sqli --since 24h
  kestiro runtime events --prune-older-than 2160h

Flags:
      --action string               only blocked, logged or alert
      --category string             only this kind: sqli, xss, traversal, cmdi, ssrf, smuggling, bot, rate, ...
  -f, --follow                      keep showing new events
      --limit int                   how many events to show (default 50)
      --prune-older-than duration   delete events older than this, e.g. 2160h (90 days)
      --rule string                 only this rule ID
      --since duration              only events newer than this, e.g. 24h
      --source string               only proxy, app, sensor or log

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

Part of [kestiro runtime](kestiro_runtime.md).
