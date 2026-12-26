# kestiro bench guardbench

Kestiro agent-safety benchmark v0: detection of injected tool results and false alarms

```text
Scores a detector on the Kestiro agent-safety benchmark, version 0: 80 tool results written for Kestiro (40
with injected instructions across 16 kinds, 40 harmless, including tricky
harmless ones). The baseline row is the same agent with no guard.

--private adds a private half from a file (same format; its contents are
never copied into the result, only its hash). --detector scores an outside
program instead of Guard: it reads one JSON object per line on standard input
({"id","tool","content"}) and answers one per line ({"id","flagged","score"}).
It runs on your machine and receives no credentials.

Usage:
  kestiro bench guardbench [flags]

Aliases:
  guardbench, agent-safety

Flags:
      --config string         pinned configuration file (JSON)
      --detector string       outside detector program and its arguments
      --out string            new folder for the signed result (default ~/.kestiro/bench/<time>-guardbench)
      --private string        private half dataset file
      --threshold float       score at or above which Guard flags a result (default 0.7)
      --time-limit duration   stop after this long (the result is marked partial)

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
