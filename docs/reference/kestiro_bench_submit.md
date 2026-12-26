# kestiro bench submit

Pack your result of the agent-safety benchmark as an entry

```text
Checks your result and puts it into one folder with the name of your team and
system, signed with your key. Nothing is sent anywhere: add the folder to a pull
request, as docs/benchmarks/agent-safety.md describes.

Usage:
  kestiro bench submit <result folder> [flags]

Examples:
  kestiro bench submit my-result --team "Example team" --system "Word list 2" --out entry

Flags:
      --about string    one line about how it works
      --link string     address with more about it
      --out string      new folder for the entry
      --system string   name of your system
      --team string     name of your team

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
