# kestiro binary analyze

Find paths from input to risky calls with Ghidra, angr or rizin

```text
Triages the program, then exports its functions and call graph with an analysis tool you installed
(Ghidra headless first, then angr, then rizin; or the one named with --tool) and looks for call paths that
start where input arrives and end in a risky call (strcpy, sprintf, system, ...).

Each path is saved as an unconfirmed finding with its call chain, for the project the file belongs to.
When no tool is installed, the triage is still shown and Kestiro says what to install.

Usage:
  kestiro binary analyze <file> [flags]

Examples:
  kestiro binary analyze ./build/parser
  kestiro binary analyze firmware.elf --tool rizin --json

Flags:
      --no-save       show the results without saving findings
      --tool string   analysis tool: auto, ghidra, angr or rizin (default "auto")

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

Part of [kestiro binary](kestiro_binary.md).
