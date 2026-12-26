# kestiro coverage intel sync

Update advisories for this project's dependencies without matching

```text
Update advisories for this project's dependencies without matching

Usage:
  kestiro coverage intel sync [flags]

Flags:
      --ecosystems strings   store the complete advisory lists of these ecosystems instead, to check without a connection (for example npm,PyPI, or all)
      --nvd int              also fetch up to this many CVE records from NVD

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

Part of [kestiro coverage intel](kestiro_coverage_intel.md).
