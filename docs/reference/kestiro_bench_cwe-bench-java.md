# kestiro bench cwe-bench-java

CWE-Bench-Java: finding 120 published flaws in real Java projects

```text
CWE-Bench-Java measures: Finding 120 published flaws in real Java projects.

Not runnable in this build: it needs the 120 projects and the scoring script in docs/benchmarks/tools.

Usage:
  kestiro bench cwe-bench-java [flags]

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
