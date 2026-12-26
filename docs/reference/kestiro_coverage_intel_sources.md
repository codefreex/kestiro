# kestiro coverage intel sources

Show where threat information comes from, and turn sources on or off

```text
Show where threat information comes from, and turn sources on or off

Usage:
  kestiro coverage intel sources [flags]
  kestiro coverage intel sources [command]

Available Commands:
  disable     Disable a source
  enable      Enable a source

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

Use "kestiro coverage intel sources [command] --help" for more information about a command.
```

Part of [kestiro coverage intel](kestiro_coverage_intel.md).

## Commands

- [kestiro coverage intel sources disable](kestiro_coverage_intel_sources_disable.md): Disable a source
- [kestiro coverage intel sources enable](kestiro_coverage_intel_sources_enable.md): Enable a source
