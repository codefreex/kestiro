# kestiro runtime layers

Show and set how each protection layer behaves

```text
Kestiro protects a running system in layers: in front of your app, inside your app, on the
server, around AI agents and at package installs. This shows what each layer does with an attack
(watch or block), what it does when Kestiro cannot be reached, and whether it is running now.

Changes reach running programs without a restart.

Usage:
  kestiro runtime layers [flags]
  kestiro runtime layers [command]

Examples:
  kestiro runtime layers
  kestiro runtime layers set app block
  kestiro runtime layers set host monitor
  kestiro runtime layers set edge --when-away block

Available Commands:
  set         Set what one layer does with an attack, or when Kestiro is away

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

Use "kestiro runtime layers [command] --help" for more information about a command.
```

Part of [kestiro runtime](kestiro_runtime.md).

## Commands

- [kestiro runtime layers set](kestiro_runtime_layers_set.md): Set what one layer does with an attack, or when Kestiro is away
