# kestiro tools

See and set up the external programs deeper analysis can use

```text
Kestiro can use programs you install yourself for deeper work: Ghidra, angr or rizin to analyse
compiled programs, AFL++, libFuzzer or Go's fuzzer to fuzz, syzkaller with QEMU for kernel fuzzing
in a lab, and Gitleaks, Trivy, OSV-Scanner, Checkov, Semgrep CE or OpenGrep as extra scans.

None of them ships with Kestiro. Each is found on PATH, through its install folder variable or at a
path you save with kestiro tools setup, and always runs as a separate program. GPL and LGPL tools
(rizin, QEMU, Semgrep CE, OpenGrep) are only ever used when you have installed them yourself.

Usage:
  kestiro tools [command]

Examples:
  kestiro tools doctor
  kestiro tools list --json
  kestiro tools setup ghidra --path /opt/ghidra_11.2.1_PUBLIC

Available Commands:
  doctor      Check the external tools and the isolation fuzzing needs
  list        List the external tools, whether each was found, its version and licence
  setup       Show how to install a tool, or save where it is installed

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

Use "kestiro tools [command] --help" for more information about a command.
```

Part of [kestiro](kestiro.md).

## Commands

- [kestiro tools doctor](kestiro_tools_doctor.md): Check the external tools and the isolation fuzzing needs
- [kestiro tools list](kestiro_tools_list.md): List the external tools, whether each was found, its version and licence
- [kestiro tools setup](kestiro_tools_setup.md): Show how to install a tool, or save where it is installed
