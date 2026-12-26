# kestiro runtime apps rules

Give connected apps a newer rule file from Kestiro

```text
Every library comes with rules inside. A newer rule file from a Kestiro release (app-rules.json)
reaches all connected apps without updating or restarting them. The file must be signed by Kestiro,
and each library checks the signature again.

Usage:
  kestiro runtime apps rules <file> [flags]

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

Part of [kestiro runtime apps](kestiro_runtime_apps.md).
