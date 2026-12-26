# kestiro bench reproduce

Repeat a published result on this computer and compare the numbers

```text
Checks the signature of a published result, runs the same suite with the same
pinned configuration, and compares every number on a scale from 0 to 100. They
must agree within one point. Times are not compared, because they depend on the
computer. A suite with an AI model is run with the same model and budget; a
model does not answer the same way twice, so small samples may differ more.

Usage:
  kestiro bench reproduce <result folder> [flags]

Examples:
  kestiro bench reproduce docs/benchmarks/results/2026-12/guardbench-v0 --key docs/benchmarks/kestiro-benchmark.pub

Flags:
      --data string     file with the public injection data
      --key strings     publisher's public key (base64 or file)
      --out string      new folder for the signed result of this run
      --path string     folder of the suite, when it needs one
      --python string   Python in which the suite's own program is installed, when it has one
      --repos string    folder with a copy of every project of a repair suite, named owner__name

Global Flags:
      --baseline string   baseline to compare with, or several separated by commas: no-guard, claude-code, codex-cli, gemini-cli, mini-swe-agent, bandit, gosec, opengrep, semgrep
      --budget float      spending cap for this command in USD (default 5)
      --config string     config file (default ~/.kestiro/config.yaml)
      --json              machine-readable output
      --model string      model for this command, as provider:model
      --no-color          plain output
      --no-update         never contact the update server
      --offline           no network except the local model endpoint
      --project string    project folder (default: current folder)
  -v, --verbose count     more logging (-v, -vv)
      --yes               answer yes to confirmations (never skips scope checks)
```

Part of [kestiro bench](kestiro_bench.md).
