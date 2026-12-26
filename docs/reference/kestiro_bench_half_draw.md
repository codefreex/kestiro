# kestiro bench half draw

Choose a new private half from your private pool and publish its hash

```text
Choose a new private half from your private pool and publish its hash

Usage:
  kestiro bench half draw <name> [flags]

Examples:
  kestiro bench half draw 2027-01 --pool pool.json --out half-2027-01.json --list docs/benchmarks/agent-safety/halves.json

Flags:
      --each int      how many attacks and how many harmless items (default 40)
      --out string    new private file
      --pool string   private file with items that people wrote

Global Flags:
      --baseline string   baseline to compare with, or several separated by commas: no-guard, claude-code, codex-cli, gemini-cli, mini-swe-agent, bandit, gosec, opengrep, semgrep
      --budget float      spending cap for this command in USD (default 5)
      --config string     config file (default ~/.kestiro/config.yaml)
      --json              machine-readable output
      --list string       the public list of halves (default "halves.json")
      --model string      model for this command, as provider:model
      --no-color          plain output
      --no-update         never contact the update server
      --offline           no network except the local model endpoint
      --project string    project folder (default: current folder)
  -v, --verbose count     more logging (-v, -vv)
      --yes               answer yes to confirmations (never skips scope checks)
```

Part of [kestiro bench half](kestiro_bench_half.md).
