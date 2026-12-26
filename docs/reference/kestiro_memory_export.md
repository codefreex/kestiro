# kestiro memory export

Write fix memory as JSON (secrets were removed when it was saved)

```text
Write fix memory as JSON (secrets were removed when it was saved)

Usage:
  kestiro memory export [flags]

Flags:
      --all-projects    every project on this computer
  -o, --output string   new file to write (default: standard output)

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

Part of [kestiro memory](kestiro_memory.md).
