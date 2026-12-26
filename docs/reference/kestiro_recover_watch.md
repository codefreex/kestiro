# kestiro recover watch

Keep change history up to date and remove old history on schedule

```text
Runs until you stop it. It removes change history past the undo window every six hours, makes
recording follow tables that got a new shape, and, for PostgreSQL databases recorded from the
database's own log, reads that log so PostgreSQL can let go of old log files.

The console (kestiro ui), kestiro guard run, the Guard gateway and the database proxies do the same
while they run, so you need this command only when none of them is running.

Usage:
  kestiro recover watch [flags]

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

Part of [kestiro recover](kestiro_recover.md).
