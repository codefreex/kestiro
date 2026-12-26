# kestiro lsp

Language server for editors (stdio, this computer only)

```text
Speaks the Language Server Protocol on standard input and output.

Editors such as VS Code start this command. It scans the open file with the local scanner and shows findings as diagnostics. It never contacts Kestiro Cloud and never sends source off this computer.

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
