# kestiro lsp

Language server for editors (stdio, this computer only)

```text
Speaks the Language Server Protocol on standard input and output.

Editors such as VS Code start this command. It checks the text that is in the editor, saved or not, with the
local scanner, and shows findings as diagnostics. It uses the same checks, scope and accepted risks as
kestiro scan. It never goes online: known flaws in packages come from what kestiro scan or kestiro coverage
intel stored on this computer. It never sends source off this computer.

Usage:
  kestiro lsp [flags]

Examples:
  kestiro lsp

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

Part of [kestiro](kestiro.md).
