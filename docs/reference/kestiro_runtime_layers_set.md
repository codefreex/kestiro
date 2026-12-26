# kestiro runtime layers set

Set what one layer does with an attack, or when Kestiro is away

```text
Layers are edge (the proxy), app (libraries inside your apps), host (the server sensor), agents
(Guard hooks in coding agents) and packages (the package firewall).

--when-away says what the layer does when it cannot reach its settings for a minute:
  keep           go on with the last settings
  monitor        record only
  block          refuse
  block_changes  refuse what deletes, sends or pushes; reading and file edits go on

A change that protects less asks for the passphrase in a terminal, so an agent cannot make it.

Usage:
  kestiro runtime layers set <layer> [monitor | block | off] [flags]

Examples:
  kestiro runtime layers set app block
  kestiro runtime layers set packages --when-away block

Flags:
      --when-away string   what the layer does when Kestiro cannot be reached: keep, monitor, block or block_changes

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

Part of [kestiro runtime layers](kestiro_runtime_layers.md).
