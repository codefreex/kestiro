# kestiro findings import

Bring in findings from another scanner (SARIF, Nuclei, GitHub, Dependabot, Snyk, Trivy and others)

```text
Bring in findings from another tool so they can be triaged and fixed here. Findings that Kestiro already
knows about are matched and not added twice. Use - to read from standard input.

Formats: sarif (SARIF 2.1.0 from Semgrep, CodeQL, Snyk and others), nuclei (JSON or JSON lines),
github-code-scanning and dependabot (the GitHub alerts API responses), snyk, semgrep, sonarqube,
trivy, checkmarx, veracode, socket, burp, zap, csv (a table with a title column), kestiro (a Kestiro export).
The format is detected when --format is not given.

Usage:
  kestiro findings import <file> [flags]

Examples:
  kestiro findings import semgrep.sarif
  gh api repos/OWNER/REPO/dependabot/alerts | kestiro findings import - --format dependabot

Flags:
      --format string   input format: auto, sarif, nuclei, github-code-scanning, dependabot or kestiro (default "auto")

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
