# kestiro extensions

Manage extensions: extra tools and MCP servers for Kestiro's agent

```text
An extension adds tools to Kestiro's agent through MCP servers. Extensions are treated as
untrusted: they install from a pinned commit or a folder, start turned off, and are used only after
you approve their exact tools. If a server later offers a tool that differs from what you approved,
the extension is blocked until you approve it again. Every call an extension's tool makes goes
through Guard, so your policies, approvals and Stop agents apply to it.

Usage:
  kestiro extensions [flags]
  kestiro extensions [command]

Available Commands:
  add         Install an extension from a pinned commit or a folder (off and unreviewed)
  approve     Approve the extension's current tools (by their digest)
  check       Start the extension's servers through Guard and compare their tools with your approval
  disable     Turn an extension off
  enable      Turn an approved extension on
  list        List extensions
  remove      Remove an extension
  show        Show an extension's tools, capabilities and review
  update      Move a git extension to another pinned commit and show what changed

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

Use "kestiro extensions [command] --help" for more information about a command.
```

Part of [kestiro](kestiro.md).

## Commands

- [kestiro extensions add](kestiro_extensions_add.md): Install an extension from a pinned commit or a folder (off and unreviewed)
- [kestiro extensions approve](kestiro_extensions_approve.md): Approve the extension's current tools (by their digest)
- [kestiro extensions check](kestiro_extensions_check.md): Start the extension's servers through Guard and compare their tools with your approval
- [kestiro extensions disable](kestiro_extensions_disable.md): Turn an extension off
- [kestiro extensions enable](kestiro_extensions_enable.md): Turn an approved extension on
- [kestiro extensions list](kestiro_extensions_list.md): List extensions
- [kestiro extensions remove](kestiro_extensions_remove.md): Remove an extension
- [kestiro extensions show](kestiro_extensions_show.md): Show an extension's tools, capabilities and review
- [kestiro extensions update](kestiro_extensions_update.md): Move a git extension to another pinned commit and show what changed
