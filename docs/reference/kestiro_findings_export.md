# kestiro findings export

Export findings as JSON (with history) or SARIF 2.1.0

```text
Export findings as JSON (with history) or SARIF 2.1.0

Usage:
  kestiro findings export [flags]

Examples:
  kestiro findings export -o findings.json
  kestiro findings export --format sarif --status open,fixing -o kestiro.sarif

Flags:
      --file string       only findings in files under this path
      --format string     json (Kestiro format, with history) or sarif (default "json")
      --kind string       kinds to include, e.g. code,secrets,deps,config
      --label string      proof labels to include: confirmed, likely, unconfirmed
      --limit int         show at most this many (0 = all)
  -o, --output string     write to this file instead of standard output
      --scan string       only findings seen in this scan (scan id, or latest)
      --search string     only findings whose title, description or rule contains this text
      --severity string   lowest severity to include: critical, high, medium, low or info
      --source string     only findings reported by this tool, e.g. kestiro or Semgrep
      --status string     statuses to include, comma-separated: open, fixing, fixed, accepted, not-reproduced, or all (default "all")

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
