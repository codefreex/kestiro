# kestiro tools setup

Show how to install a tool, or save where it is installed

```text
Without --path, shows how to install the tool on this computer. Kestiro never downloads or installs
tools itself. With --path, saves where the tool is installed (a folder for Ghidra, the program itself for
the others) after checking it is there.

Usage:
  kestiro tools setup <tool> [flags]

Examples:
  kestiro tools setup aflplusplus
  kestiro tools setup ghidra --path /opt/ghidra_11.2.1_PUBLIC
  kestiro tools setup rizin --forget

Flags:
      --forget        forget a saved path
      --path string   where the tool is installed (Ghidra: its folder; others: the program)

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

Part of [kestiro tools](kestiro_tools.md).
