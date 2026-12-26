# kestiro tripwire check

Look for planted decoy values in a file, paste or log

```text
Search text for the values of planted tripwires. Finding one outside the place it was planted
means it was copied: each match is recorded as a touch and raises an alert. Exits with code 1 when
something is found.

Usage:
  kestiro tripwire check <file | -> [flags]

Examples:
  kestiro tripwire check leaked-paste.txt
  journalctl -u app | kestiro tripwire check -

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

Part of [kestiro tripwire](kestiro_tripwire.md).
