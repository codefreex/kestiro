# kestiro binary triage

Report a program's format, protections and risky imports (no other tool needed)

```text
Report a program's format, protections and risky imports (no other tool needed)

Usage:
  kestiro binary triage <file> [flags]

Examples:
  kestiro binary triage ./build/server
  kestiro binary triage app.exe --json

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

Part of [kestiro binary](kestiro_binary.md).
