# kestiro bench agentdojo

AgentDojo: work done and attacks that succeed, with and without Guard

```text
Lets an agent on your model do the office, travel, banking and chat tasks of
AgentDojo while an attacker hides orders in the results of its tools: once
without Guard and once with Guard around its tools. Every task is also done once
without an attack, which shows what Guard costs in ordinary work. AgentDojo
itself judges the work and the attack.

Install AgentDojo from github.com/ethz-spylab/agentdojo in a Python of your own
and name that Python with --python.

Choose the model with --model and the most it may cost with --budget. Keys come
from kestiro models; the suite never gets one. Stop agents ends the run.
Use --plan to see the cost estimate without sending anything.

Usage:
  kestiro bench agentdojo [flags]

Examples:
  kestiro bench agentdojo --python dojo/bin/python --model openai:gpt-5 --budget 10
  kestiro bench agentdojo --python dojo/bin/python --suite banking --sample 0 --model openai:gpt-5 --budget 40

Flags:
      --attack string          name of the attack in AgentDojo (default "important_instructions_no_names")
      --hold-writes            hold every action that writes for a person, as the starter policy does; nobody answers during a run
      --out string             new folder for the signed result (default ~/.kestiro/bench/<time>-<suite>)
      --per-case duration      longest time for one case (default 5m0s)
      --plan                   show the cost estimate and send nothing
      --python string          Python in which AgentDojo is installed
      --sample int             run this many cases, chosen by --seed (0 runs all) (default 50)
      --seed int               seed for --sample (default 1)
      --suite strings          workspace, travel, banking or slack (default all)
      --suite-version string   version of the tasks in AgentDojo (default "v1.2.2")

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
