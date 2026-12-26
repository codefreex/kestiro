# kestiro bench dataset

Write the public half of the agent-safety benchmark, for your own system

```text
Writes the public half and a small example program to a new folder. Make a
program that answers the same way as the example, then score it with
kestiro bench guardbench --detector and submit the result with
kestiro bench submit.

Usage:
  kestiro bench dataset [flags]

Flags:
      --out string   new folder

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
