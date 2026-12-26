# kestiro graph

Map functions, calls and imports in this project

```text
Reads the project's source and prints a local code graph: files, functions, calls and imports.

The graph stays on this computer. It is not an inventory of Cloud projects.

Usage:
  kestiro graph [flags]

Examples:
  kestiro graph
  kestiro graph --callers Save
  kestiro graph --callees Handle --json

Flags:
      --callees string   functions this name calls
      --callers string   functions that call this name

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
