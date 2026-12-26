# kestiro knowledge search

Search the index; every hit has a citation

```text
Search the index; every hit has a citation

Usage:
  kestiro knowledge search "<words>" [flags]

Examples:
  kestiro knowledge search "password check"

Flags:
      --kind strings   limit to code, findings or documents
      --limit int      most hits (1 to 50) (default 10)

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

Part of [kestiro knowledge](kestiro_knowledge.md).
