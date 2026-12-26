# kestiro perf

Find out whether a change made your app slower

```text
Compare how fast something was before and after a change: a command, benchmark
results, or the traces of a running service.

Times are never the same twice, so Kestiro does not compare two numbers. It
compares many measurements, gives the range in which the real change lies, and
reports a slowdown only when luck is very unlikely (less than 1 in 100, for all
compared operations together). When the measurements do not settle it, it says
so and tells how many more are needed.

The exit code is 1 when something became slower.

Usage:
  kestiro perf [command]

Available Commands:
  bench       Time a command before and after your change
  compare     Compare two files with benchmark results
  traces      Find operations that became slower in traces of a running service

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

Use "kestiro perf [command] --help" for more information about a command.
```

Part of [kestiro](kestiro.md).

## Commands

- [kestiro perf bench](kestiro_perf_bench.md): Time a command before and after your change
- [kestiro perf compare](kestiro_perf_compare.md): Compare two files with benchmark results
- [kestiro perf traces](kestiro_perf_traces.md): Find operations that became slower in traces of a running service
