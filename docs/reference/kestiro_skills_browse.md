# kestiro skills browse

List what a signed registry offers

```text
Reads the index of a registry (Kestiro's own when you name none), checks that enough of the
maintainers you trust signed it, and lists its skills and Guard policies. Installed skills whose
version the maintainers withdrew are turned off.

Usage:
  kestiro skills browse [registry] [flags]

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

Part of [kestiro skills](kestiro_skills.md).
