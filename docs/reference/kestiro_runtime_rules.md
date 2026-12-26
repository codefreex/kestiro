# kestiro runtime rules

Temporary block rules that stop a known exploit until the fix ships

```text
A temporary block rule stops one exploit at the proxy while the code fix is on its way. Rules are
made from confirmed findings (kestiro runtime rules add --finding KST-12, or automatically by the
proxy) and removed when the finding is fixed. You can also add one by route.

Usage:
  kestiro runtime rules [command]

Examples:
  kestiro runtime rules list
  kestiro runtime rules add --finding KST-12
  kestiro runtime rules add --route /api/search --attack sqli --param q
  kestiro runtime rules mode tbr_1a2b3c block
  kestiro runtime rules remove tbr_1a2b3c
  kestiro runtime rules builtin

Available Commands:
  add         Add a temporary block rule from a confirmed finding or for a route
  builtin     List the built-in detection rules
  list        List temporary block rules
  mode        Switch a temporary block rule between monitor and block
  remove      Remove a temporary block rule
  sync        Add rules for confirmed findings and remove rules whose finding is fixed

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

Use "kestiro runtime rules [command] --help" for more information about a command.
```

Part of [kestiro runtime](kestiro_runtime.md).

## Commands

- [kestiro runtime rules add](kestiro_runtime_rules_add.md): Add a temporary block rule from a confirmed finding or for a route
- [kestiro runtime rules builtin](kestiro_runtime_rules_builtin.md): List the built-in detection rules
- [kestiro runtime rules list](kestiro_runtime_rules_list.md): List temporary block rules
- [kestiro runtime rules mode](kestiro_runtime_rules_mode.md): Switch a temporary block rule between monitor and block
- [kestiro runtime rules remove](kestiro_runtime_rules_remove.md): Remove a temporary block rule
- [kestiro runtime rules sync](kestiro_runtime_rules_sync.md): Add rules for confirmed findings and remove rules whose finding is fixed
