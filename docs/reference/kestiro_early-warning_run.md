# kestiro early-warning run

Look now, and keep looking until you stop it

```text
Looks at every watched place: folders every 10 seconds, storage every 30. The console (kestiro ui)
does the same while it is open, so run this where no console runs, for example as a service on a
file server.

Usage:
  kestiro early-warning run [flags]

Flags:
      --once   look one time and stop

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

Part of [kestiro early-warning](kestiro_early-warning.md).
