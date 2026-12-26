# kestiro coverage outside

Check registered assets from the outside and give a grade

```text
Check each registered, verified domain, host or web address: whether it
answers, when its certificate expires, and whether SPF and DMARC are
published. Unverified assets are skipped. Nothing is sent to a host that is
not registered and verified.

Usage:
  kestiro coverage outside [flags]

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

Part of [kestiro coverage](kestiro_coverage.md).
