# kestiro guard sessions verify

Check that a session record was not changed

```text
Recompute every record's hash and link. Exits 1 and names the first broken link when anything was changed, removed or added.

Usage:
  kestiro guard sessions verify <session> [flags]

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

Part of [kestiro guard sessions](kestiro_guard_sessions.md).
