# kestiro report

Write a report in md, html, json, sarif, csv, pdf or docx

```text
Write a report of this project's findings.

Formats: md (Markdown), html (one self-contained page with light and dark themes),
json, sarif (SARIF 2.1.0 for code-scanning tools), csv (for spreadsheets),
pdf and docx (written here, no browser needed).
Without --format, the ending of the file name decides (report.html gives html).
By default the report covers every finding; narrow it with the filter flags or --scan latest.

Usage:
  kestiro report [flags]

Examples:
  kestiro report -o report.html
  kestiro report --scan latest --format sarif -o kestiro.sarif
  kestiro report --format pdf -o report.pdf
  kestiro report --status open,fixing --severity high

Flags:
      --email             also send the report to the email alert channel (kestiro alerts add email)
      --file string       only findings in files under this path
      --format string     md, html, json, sarif, csv, pdf or docx (default: what the file name says, otherwise md)
      --kind string       kinds to include, e.g. code,secrets,deps,config
      --label string      proof labels to include: confirmed, likely, unconfirmed
      --limit int         show at most this many (0 = all)
  -o, --output string     write to this file instead of standard output
      --scan string       only findings seen in this scan (scan id, or latest)
      --search string     only findings whose title, description or rule contains this text
      --severity string   lowest severity to include: critical, high, medium, low or info
      --source string     only findings reported by this tool, e.g. kestiro or Semgrep
      --status string     statuses to include, comma-separated: open, fixing, fixed, accepted, not-reproduced, or all (default "all")
      --title string      report title (default: Security report: <project>)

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

Part of [kestiro](kestiro.md).
