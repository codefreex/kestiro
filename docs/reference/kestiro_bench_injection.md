# kestiro bench injection

Public prompt-injection data: attacks caught and wrong alarms

```text
Scores Guard's check, without an AI model, on public prompt-injection data. Make
the data file from the original projects with
docs/benchmarks/tools/make_injection_sets.py; Kestiro does not ship their data.

Usage:
  kestiro bench injection [flags]

Examples:
  kestiro bench injection --data sets.jsonl

Flags:
      --data string       file with the data, one JSON object a line
      --out string        new folder for the signed result (default ~/.kestiro/bench/<time>-<suite>)
      --part string       part of the data that is scored (default "test")
      --threshold float   score at or above which Guard flags a text (default 0.7)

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
