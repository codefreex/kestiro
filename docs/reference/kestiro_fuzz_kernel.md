# kestiro fuzz kernel

Kernel fuzzing with syzkaller in a lab, or import kernel crash reports

```text
Kernel fuzzing crashes the machines it runs on, so it runs only in a lab: --environment lab is
required, the syzkaller configuration must use QEMU virtual machines and its dashboard must listen on
127.0.0.1. syzkaller and QEMU are programs you install; Kestiro starts syz-manager as a separate process.

Crashes become unconfirmed findings: reproduce them with syzkaller's syz-repro before trusting them.

Usage:
  kestiro fuzz kernel [command]

Available Commands:
  import      Save KASAN or syzbot crash reports as unconfirmed findings
  run         Run syz-manager in a lab for a set time and save the crashes it finds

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

Use "kestiro fuzz kernel [command] --help" for more information about a command.
```

Part of [kestiro fuzz](kestiro_fuzz.md).

## Commands

- [kestiro fuzz kernel import](kestiro_fuzz_kernel_import.md): Save KASAN or syzbot crash reports as unconfirmed findings
- [kestiro fuzz kernel run](kestiro_fuzz_kernel_run.md): Run syz-manager in a lab for a set time and save the crashes it finds
