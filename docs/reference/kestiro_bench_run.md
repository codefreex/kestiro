# kestiro bench run

Run every suite that needs nothing but Kestiro, or a pinned configuration

```text
Without options this runs the agent-safety benchmark, the recovery test suite on
SQLite and the layered protection test suite, one after another, and writes one
signed result folder for each.

--config names a pinned configuration instead: a JSON file with a list called
suites, or the config.json of a published result.

Usage:
  kestiro bench run [flags]

Examples:
  kestiro bench run
  kestiro bench run --config docs/benchmarks/pinned.json --path BenchmarkJava --out results/2027-01

Flags:
      --config string   pinned configuration file (JSON)
      --data string     file with the public injection data, when the configuration needs it
      --out string      new folder for the signed results
      --path string     folder of a suite, when the configuration has one that needs it
      --python string   Python in which the suite's own program is installed, when it has one
      --repos string    folder with a copy of every project of a repair suite, named owner__name

Global Flags:
      --baseline string   baseline to compare with, or several separated by commas: no-guard, claude-code, codex-cli, gemini-cli, mini-swe-agent, bandit, gosec, opengrep, semgrep
      --budget float      spending cap for this command in USD (default 5)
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
