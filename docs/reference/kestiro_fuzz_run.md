# kestiro fuzz run

Fuzz one target in isolation, then replay and prove each crash

```text
Fuzzes a target for --time (10 minutes by default; 10 seconds to 24 hours) inside an isolated container
with no network, then replays each distinct crash three times in fresh ones.

The target is a Go fuzz test (path:FuzzName, or just FuzzName) or a harness file as kestiro fuzz plan
lists it. It runs in the official image of the language, in the version the project asks for; C and C++
targets are built with clang (libFuzzer) or afl-clang-fast (AFL++) in the image aflplusplus/aflplusplus.
A guided fuzzer that comes with Kestiro runs the Rust, C#, PHP, Ruby, Python and JavaScript targets, so
nothing has to be added to the project.

The packages the project depends on are installed first, in a step of their own that reaches only the
package registries, and kept for the next run. The fuzzing itself has no network.

A run is saved every 15 seconds to 10 minutes, depending on its length. If it is stopped or the computer
restarts, continue it with --resume and its run ID: it keeps the inputs saved so far and spends only
the time that was left.

Every crash is saved as a finding. Three replays out of three in the same place write a signed proof
and confirm it; anything less leaves it unconfirmed and marked not reproduced.

Usage:
  kestiro fuzz run [target] [flags]

Examples:
  kestiro fuzz run FuzzParseHeader --time 5m
  kestiro fuzz run parsers/fuzz_record.c --engine aflplusplus --time 30m --seeds corpus/records
  kestiro fuzz run --resume fzr_0a1b2c

Flags:
      --build string       C/C++ only: your own build command; it must write .kestiro-fuzz/bin/target
      --engine string      fuzzing engine: auto, go, libfuzzer, aflplusplus, rust, csharp, php, ruby, python or javascript (default "auto")
      --image string       container image to use instead of the default for the engine
      --isolation string   isolation to use: auto, microvm, gvisor or docker (default "auto")
      --offline            use only packages that are installed already; never download
      --resume string      continue a stopped or interrupted run by its ID
      --seeds string       folder of starting inputs, inside the project
      --time duration      how long to fuzz (10s to 24h) (default 10m0s)

Global Flags:
      --budget float     spending cap for this command in USD (default 5)
      --config string    config file (default ~/.kestiro/config.yaml)
      --json             machine-readable output
      --model string     model for this command, as provider:model
      --no-color         plain output
      --no-update        never contact the update server
      --project string   project folder (default: current folder)
  -v, --verbose count    more logging (-v, -vv)
      --yes              answer yes to confirmations (never skips scope checks)
```

Part of [kestiro fuzz](kestiro_fuzz.md).
