# kestiro coverage simulate

Safety replay: what a playbook would have done over past events

```text
Replays a playbook against past events (JSON Lines: time, type, severity,
confidence, data, and optionally label "malicious" or "benign") and shows what
it would have done, including false actions on benign events. Nothing is sent
to any vendor. With --out the report is written and signed. A playbook acts
above Ask first only when its production_raise block points at a signed replay
of that exact playbook, covering 30 days of events, made in the last 30 days,
with no false actions.

Usage:
  kestiro coverage simulate <playbook> [flags]

Flags:
      --controls string    controls file, for the list of critical systems
      --days int           how many days back to replay (default 30)
      --events string      past events as JSON Lines (required)
      --out string         write and sign the report in this new folder
      --playbooks string   playbook folder (default ~/.kestiro/coverage/playbooks)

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

Part of [kestiro coverage](kestiro_coverage.md).
