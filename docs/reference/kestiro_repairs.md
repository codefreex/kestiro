# kestiro repairs

Plan, approve and undo repairs of payments, orders and unfinished jobs

```text
Plan, approve and undo repairs of payments, orders and unfinished jobs

Usage:
  kestiro repairs [command]

Available Commands:
  apply       Write an approved repair
  done        Close a step that you did yourself
  list        List repairs
  plan        Choose how to put things right; nothing is written yet
  show        Show the steps of a repair
  undo        Plan to take a repair back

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

Use "kestiro repairs [command] --help" for more information about a command.
```

Part of [kestiro](kestiro.md).

## Commands

- [kestiro repairs apply](kestiro_repairs_apply.md): Write an approved repair
- [kestiro repairs done](kestiro_repairs_done.md): Close a step that you did yourself
- [kestiro repairs list](kestiro_repairs_list.md): List repairs
- [kestiro repairs plan](kestiro_repairs_plan.md): Choose how to put things right; nothing is written yet
- [kestiro repairs show](kestiro_repairs_show.md): Show the steps of a repair
- [kestiro repairs undo](kestiro_repairs_undo.md): Plan to take a repair back
