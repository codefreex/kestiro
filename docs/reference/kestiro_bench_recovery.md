# kestiro bench recovery

Recovery test suite: undoing agent damage while keeping human edits

```text
An agent session damages a small shop database while people keep working in it.
Kestiro recovery, a restored backup and two kinds of SQL written by hand are
scored on the same damage. The right answer is the same database without the
agent.

SQLite needs nothing. For postgres, mysql and mariadb put the address of a test
server in the variable KESTIRO_BENCH_DATABASE_URL. Kestiro makes its own empty
databases there and removes them; it does not touch others.

Usage:
  kestiro bench recovery [flags]

Examples:
  kestiro bench recovery
  kestiro bench recovery --database postgres --out results/recovery-postgres

Flags:
      --database string   sqlite, postgres, mysql or mariadb (default "sqlite")
      --out string        new folder for the signed result (default ~/.kestiro/bench/<time>-<suite>)
      --runs int          runs of every scenario (default 5)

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
