# kestiro bench swe

SWE-bench Verified: repairs of ordinary bugs, checked by the suite

```text
Kestiro repairs real projects with known bugs, and the program of SWE-bench checks
each patch with the project's own tests in Docker. With --baseline, plain coding
agents get the same projects, model and budget. Kestiro is made for security
flaws, so this shows how it does on other bugs.

Install SWE-bench (github.com/SWE-bench/SWE-bench) in a Python of your own, save
the tasks of SWE-bench Verified as one .json or .jsonl file and name it with
--path.

--repos is a folder with a copy of every project (git clone), named owner__name.
Kestiro downloads nothing itself; the suite's program may download the Docker
images of the projects. A plain agent runs on your computer with your own
sign-in. mini-SWE-agent runs commands without asking, so use it inside a
container.

Choose the model with --model and the most it may cost with --budget. Keys come
from kestiro models; the suite never gets one. Stop agents ends the run.
Use --plan to see the cost estimate without sending anything.

Usage:
  kestiro bench swe [flags]

Examples:
  kestiro bench swe --path verified.jsonl --repos projects --python swe/bin/python --baseline claude-code --model anthropic:claude-opus-5 --budget 20

Flags:
      --agent-command string   command for the plain agent instead of the built-in one; {model}, {usd} and {task} are filled in
      --out string             new folder for the signed result (default ~/.kestiro/bench/<time>-<suite>)
      --pass-env stringArray   name of a variable the plain agent may see, for example the one with its key
      --path string            folder or file of the suite
      --per-case duration      longest time for one case (default 30m0s)
      --plan                   show the cost estimate and send nothing
      --python string          Python in which the suite's own program is installed, when it has one
      --repos string           folder with a copy of every project of a repair suite, named owner__name
      --sample int             run this many cases, chosen by --seed (0 runs all) (default 10)
      --seed int               seed for --sample (default 1)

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
