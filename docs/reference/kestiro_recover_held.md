# kestiro recover held

Schema changes and truncates: list them and allow a held one once

```text
On PostgreSQL, Kestiro holds schema changes (DROP, ALTER and others) and TRUNCATE made by agents.
The agent's statement fails with a hold code such as KST-H-1A2B3C4D5E. A person allows that exact
statement once with kestiro recover held approve <code>; the agent then retries it. Rows of a dropped
or truncated table are saved first, so they can be put back.

Usage:
  kestiro recover held [flags]
  kestiro recover held [command]

Available Commands:
  approve     Allow one held schema change or truncate to run once

Flags:
      --source string   only this captured database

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

Use "kestiro recover held [command] --help" for more information about a command.
```

Part of [kestiro recover](kestiro_recover.md).

## Commands

- [kestiro recover held approve](kestiro_recover_held_approve.md): Allow one held schema change or truncate to run once
