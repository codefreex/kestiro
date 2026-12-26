# kestiro bench terms

Show which tools allow measurements of them to be published

```text
Some products forbid publishing measurements of them. This list says what each
licence says, where it says it, and when it was read (without a date: not yet).
It is a reading aid, not legal advice; read the terms again before you publish.

A results page leaves out every tool marked "no", and every tool marked "ask"
until a person's decision is written down (kestiro bench page --permissions).

Usage:
  kestiro bench terms [flags]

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
