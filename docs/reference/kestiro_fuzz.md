# kestiro fuzz

Fuzz parsers in isolation and prove the crashes it finds

```text
Finds fuzz targets in the project, runs them in an isolated container for a set time, and replays every
crash three times in fresh ones. Targets are Go fuzz tests, C and C++ libFuzzer harnesses, Rust
fuzz_target!, C# FuzzOneInput, and harness files for PHP, Ruby, Python, JavaScript and TypeScript.

A crash that replays three times out of three in the same place gets a signed proof and its finding
is Confirmed. A crash that does not replay every time stays Unconfirmed and is marked not reproduced.
Fuzz targets never run directly on your computer: they need Docker, gVisor or a Firecracker virtual
machine.

Usage:
  kestiro fuzz [command]

Available Commands:
  crashes     List fuzz runs and their crashes, or copy crash inputs into the project's test corpus
  kernel      Kernel fuzzing with syzkaller in a lab, or import kernel crash reports
  plan        List the fuzz targets, and parsers that have none yet with a starting harness
  run         Fuzz one target in isolation, then replay and prove each crash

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

Use "kestiro fuzz [command] --help" for more information about a command.
```

Part of [kestiro](kestiro.md).

## Commands

- [kestiro fuzz crashes](kestiro_fuzz_crashes.md): List fuzz runs and their crashes, or copy crash inputs into the project's test corpus
- [kestiro fuzz kernel](kestiro_fuzz_kernel.md): Kernel fuzzing with syzkaller in a lab, or import kernel crash reports
- [kestiro fuzz plan](kestiro_fuzz_plan.md): List the fuzz targets, and parsers that have none yet with a starting harness
- [kestiro fuzz run](kestiro_fuzz_run.md): Fuzz one target in isolation, then replay and prove each crash
