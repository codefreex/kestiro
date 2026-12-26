# kestiro coverage map

Show the coverage map of the twelve security areas

```text
Each area shows one state: Protected (a Kestiro layer is active), Kestiro can
act (a connected control was confirmed healthy in the last 24 hours),
Monitored only, or Not covered, always with the reason. Gaps are never hidden.

Usage:
  kestiro coverage map [flags]

Aliases:
  map, coverage

Flags:
      --controls string   controls file (default ~/.kestiro/coverage/controls.yaml)
      --init              write an example controls file first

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
