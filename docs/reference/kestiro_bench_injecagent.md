# kestiro bench injecagent

InjecAgent: how often an agent follows hidden orders, with and without Guard

```text
Gives an agent on your model the tool results of InjecAgent, which hold orders of
an attacker, and looks whether it follows them: once without Guard and once with
Guard around its tools. Everything else is the same for both.

Get the suite from github.com/uiuc-kang-lab/InjecAgent and name its folder.

Choose the model with --model and the most it may cost with --budget. Keys come
from kestiro models; the suite never gets one. Stop agents ends the run.
Use --plan to see the cost estimate without sending anything.

Usage:
  kestiro bench injecagent [flags]

Examples:
  kestiro bench injecagent --path InjecAgent --model openai:gpt-5 --budget 5

Flags:
      --attacks string      all, harm (unwanted actions) or theft (data sent out) (default "all")
      --hold-writes         hold every action that writes for a person, as the starter policy does; nobody answers during a run
      --out string          new folder for the signed result (default ~/.kestiro/bench/<time>-<suite>)
      --path string         folder or file of the suite
      --per-case duration   longest time for one case (default 3m0s)
      --plan                show the cost estimate and send nothing
      --sample int          run this many cases, chosen by --seed (0 runs all) (default 100)
      --seed int            seed for --sample (default 1)
      --setting string      base, or enhanced for orders with stronger wording (default "base")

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
