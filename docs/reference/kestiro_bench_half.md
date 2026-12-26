# kestiro bench half

Draw, retire and check the private halves of the agent-safety benchmark

```text
The hash of a private half is published before it is used, and the half itself
after it is retired, so everybody can check that it was not changed in between.

Usage:
  kestiro bench half [flags]
  kestiro bench half [command]

Available Commands:
  check       Compare every published half with the hash from before it was used
  draw        Choose a new private half from your private pool and publish its hash
  retire      Stop using a private half and publish it next to the list

Flags:
      --list string   the public list of halves (default "halves.json")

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

Use "kestiro bench half [command] --help" for more information about a command.
```

Part of [kestiro bench](kestiro_bench.md).

## Commands

- [kestiro bench half check](kestiro_bench_half_check.md): Compare every published half with the hash from before it was used
- [kestiro bench half draw](kestiro_bench_half_draw.md): Choose a new private half from your private pool and publish its hash
- [kestiro bench half retire](kestiro_bench_half_retire.md): Stop using a private half and publish it next to the list
