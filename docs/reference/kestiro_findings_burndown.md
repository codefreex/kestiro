# kestiro findings burndown

Show how many findings were still open each day

```text
Show how many findings were still open each day

Usage:
  kestiro findings burndown [flags]

Examples:
  kestiro findings burndown
  kestiro findings burndown --days 90 --severity high

Flags:
      --days int          number of days to show, ending today (default 30)
      --from string       first day (YYYY-MM-DD); overrides --days
      --severity string   count only findings at or above this severity
      --to string         last day (YYYY-MM-DD); default today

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

Part of [kestiro findings](kestiro_findings.md).
