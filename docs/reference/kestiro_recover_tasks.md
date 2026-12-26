# kestiro recover tasks

Refunds, charges and reviews a recovery left for you

```text
Refunds, charges and reviews a recovery left for you

Usage:
  kestiro recover tasks [flags]
  kestiro recover tasks [command]

Available Commands:
  done        Mark a task done

Flags:
      --all   include done tasks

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

Use "kestiro recover tasks [command] --help" for more information about a command.
```

Part of [kestiro recover](kestiro_recover.md).

## Commands

- [kestiro recover tasks done](kestiro_recover_tasks_done.md): Mark a task done
