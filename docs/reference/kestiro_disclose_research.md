# kestiro disclose research

Look for flaws in an open-source project, on a local copy

```text
Copies the project to this computer, scans it, reproduces what it finds and writes a fix with a test. Only flaws
with a signed proof and a confidence of at least 0.85 become a draft. Nothing is sent to anyone, and the
project's servers are not touched. It uses your model within --budget. Use --plan to see the cost estimate
without copying the project or sending anything.

Usage:
  kestiro disclose research <repository> [flags]

Examples:
  kestiro disclose research https://github.com/owner/project --max 3
  kestiro disclose research https://github.com/owner/project --plan

Flags:
      --max int          reproduce at most this many findings, the worst first (default 10, up to 100)
      --plan             show the cost estimate and send nothing
      --program string   report through this programme instead of to the maintainers
      --ref string       branch or tag (default: the main branch)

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

Part of [kestiro disclose](kestiro_disclose.md).
