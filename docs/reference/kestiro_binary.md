# kestiro binary

Look inside compiled programs: protections, risky calls and call paths

```text
Reads compiled programs (ELF, PE and Mach-O) without running them.

triage needs nothing else: it reports the format, the architecture, the protections the program was
built with (NX, position independence, RELRO, stack protector, fortification, Control Flow Guard,
signature) and the risky library functions it imports.

analyze also builds the call graph with Ghidra, angr or rizin (installed by you, run as a separate
program) and turns every path from input to a risky call into an unconfirmed finding with its call
chain. Nothing here confirms a finding; a crash that shows again in isolation does (kestiro fuzz).

Usage:
  kestiro binary [command]

Available Commands:
  analyze     Find paths from input to risky calls with Ghidra, angr or rizin
  triage      Report a program's format, protections and risky imports (no other tool needed)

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

Use "kestiro binary [command] --help" for more information about a command.
```

Part of [kestiro](kestiro.md).

## Commands

- [kestiro binary analyze](kestiro_binary_analyze.md): Find paths from input to risky calls with Ghidra, angr or rizin
- [kestiro binary triage](kestiro_binary_triage.md): Report a program's format, protections and risky imports (no other tool needed)
