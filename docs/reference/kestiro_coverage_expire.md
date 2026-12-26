# kestiro coverage expire

Remove every block whose time limit has passed (run on a schedule)

```text
Remove every block whose time limit has passed (run on a schedule)

Usage:
  kestiro coverage expire [flags]

Flags:
      --zone string   Cloudflare zone ID (default KESTIRO_CLOUDFLARE_ZONE_ID)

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
