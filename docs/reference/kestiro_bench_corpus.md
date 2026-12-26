# kestiro bench corpus

Your own labelled code: precision and wrong alarms of Kestiro and other scanners

```text
Scans a folder of code whose real flaws are written down in labels.json, and
compares the findings with it. The form of labels.json is described in
docs/benchmarks/corpus.md.

--baseline runs a scanner that you installed (bandit, gosec, opengrep, semgrep) or a
plain coding agent (claude-code, codex-cli, gemini-cli, mini-swe-agent)
on the same cases. A plain agent needs --model and --budget, and Kestiro gets the
same model and the same budget. The agent runs on your computer with your own
sign-in, sees one file at a time under a neutral name, and is asked for a verdict.
mini-SWE-agent runs commands without asking, so use it inside a container.

Not every product allows measurements of it to be published. See
kestiro bench terms.

Usage:
  kestiro bench corpus [flags]

Examples:
  kestiro bench corpus --path my-corpus --baseline semgrep --tool-arg --config --tool-arg my-rules.yaml
  kestiro bench corpus --path my-corpus --model openai:gpt-5 --baseline codex-cli --budget 5 --sample 40

Flags:
      --agent-command string      command for the plain agent instead of the built-in one; {model}, {usd} and {task} are filled in
      --out string                new folder for the signed result (default ~/.kestiro/bench/<time>-<suite>)
      --part string               all, or a fixed half of the cases: dev (work on it) or test (only score it) (default "all")
      --pass-env stringArray      name of a variable the plain agent may see, for example the one with its key
      --path string               folder of the suite
      --per-case duration         longest time for one case with an AI model (default 3m0s)
      --sample int                keep this many cases, chosen by --seed
      --seed int                  seed for --sample (default 1)
      --tool-arg stringArray      argument for the scanner in --baseline (repeat it)
      --tool-report stringArray   score a saved SARIF report: name[@version]=file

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
