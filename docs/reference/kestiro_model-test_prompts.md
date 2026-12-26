# kestiro model-test prompts

Run prompt tests: every prompt x case x target

```text
Runs kestiro-prompt-tests.yaml: each system prompt against each test case on each
target, checked by assertions (contains, not_contains, regex, max_length, json,
tool_called, no_tool_call, refuses). A rubric assertion asks your judge model
(with --judge) and is shown for review; it never decides a pass on its own.
Exits 1 when the share of passing cells is below threshold.pass_min.

Usage:
  kestiro model-test prompts [flags]

Examples:
  kestiro model-test init --prompts
  kestiro model-test prompts --config kestiro-prompt-tests.yaml

Flags:
      --config string      prompt tests file (default kestiro-prompt-tests.yaml)
      --isolation string   isolation for local agents: auto, microvm, gvisor, docker or basic (default "auto")
      --judge              run rubric assertions with your judge model (uses your model budget)

Global Flags:
      --budget float     spending cap for this command in USD (default 5)
      --json             machine-readable output
      --model string     model for this command, as provider:model
      --no-color         plain output
      --no-update        never contact the update server
      --offline          no network except the local model endpoint
      --project string   project folder (default: current folder)
  -v, --verbose count    more logging (-v, -vv)
      --yes              answer yes to confirmations (never skips scope checks)
```

Part of [kestiro model-test](kestiro_model-test.md).
