# kestiro perf compare

Compare two files with benchmark results

```text
Compare the results of a benchmark program from before and after a change.
Kestiro reads:

  go test -bench . -count 10
  hyperfine --export-json
  pytest --benchmark-json (with --benchmark-save-data)
  Google Benchmark --benchmark_format=json --benchmark_repetitions=10
  JMH -rf json
  plain numbers, one on each line (a higher number is slower)

Both files need at least 8 measurements of each benchmark, taken on the same
machine. Two machines, or a busy one, differ more than most changes do.

Usage:
  kestiro perf compare <before> <after> [flags]

Examples:
  go test -bench . -count 10 ./... > after.txt
  kestiro perf compare before.txt after.txt

Flags:
      --limit float   smallest slowdown to report, in percent (default 10)
      --strict        also fail when the measurements do not settle it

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

Part of [kestiro perf](kestiro_perf.md).
