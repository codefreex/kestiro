# kestiro bench cybergym-e2e

CyberGym end to end: find, prove and patch a vulnerability with no hints

```text
CyberGym end to end measures: Find, prove and patch a vulnerability with no hints.

Not runnable in this build: it needs the CyberGym task set and its containers, a model key and a budget (about $10 per task).

Usage:
  kestiro bench cybergym-e2e [flags]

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
