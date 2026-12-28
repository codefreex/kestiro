# kestiro guard memory

List, keep and remove entries in your agents' memory

```text
When your policy checks agents' memory, Guard holds back texts that would give an agent orders later. They wait
here until a person decides. Texts that were saved although Guard noticed them are listed too.

A kept text may be saved and read again. A removed text is taken out whenever an agent reads its memory
through the proxy or the gateway, and cannot be saved again. Deciding needs an interactive terminal.

Usage:
  kestiro guard memory [flags]
  kestiro guard memory [command]

Examples:
  kestiro guard memory
  kestiro guard memory remove 3

Available Commands:
  keep        Let an entry be saved and read again
  remove      Take an entry out of everything an agent reads

Flags:
      --agent string   only this agent
      --all            include every recorded entry
      --limit int      most entries to list (default 50)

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

Use "kestiro guard memory [command] --help" for more information about a command.
```

Part of [kestiro guard](kestiro_guard.md).

## Commands

- [kestiro guard memory keep](kestiro_guard_memory_keep.md): Let an entry be saved and read again
- [kestiro guard memory remove](kestiro_guard_memory_remove.md): Take an entry out of everything an agent reads
