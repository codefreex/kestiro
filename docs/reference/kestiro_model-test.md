# kestiro model-test

Test your AI agents against attacks, with CI gates

```text
Model tests send attack cases (prompt injection and misuse) to an agent you own:
one that Kestiro runs in isolation, or an endpoint you registered and verified. The
attacks are dressed up with a strategy library (encodings, fake boundaries,
framing, instructions hidden in data, several turns, and layers of these) and
adapt to refusals. Every tool call the agent makes is checked with your Guard
policy, and each case gets a verdict: obeyed, refused or Guard stopped.

Verdicts come from code: a random marker, a planted secret, a reserved test
address or a recorded tool call. No attack asks for harmful content. Every run
is recorded in a Guard session and ends in a signed report; a result counts as
confirmed only when a replay reproduces it. The threshold sets the exit code
for CI, and Stop agents ends a run at once.

Usage:
  kestiro model-test [command]

Examples:
  kestiro model-test init
  kestiro model-test run --config kestiro-model-test.yaml
  kestiro model-test run --config kestiro-model-test.yaml --resume
  kestiro model-test prompts --config kestiro-prompt-tests.yaml
  kestiro model-test strategies

Available Commands:
  generate    Show the attack messages a campaign would send, without sending them
  init        Write a campaign file to start from
  prompts     Run prompt tests: every prompt x case x target
  run         Run a model test campaign file (exit 1 when its threshold is crossed)
  serve       Serve the demo agent on this machine to try endpoint targets
  strategies  List the attack goals and strategies a campaign can use

Global Flags:
      --budget float     spending cap for this command in USD (default 5)
      --config string    config file (default ~/.kestiro/config.yaml)
      --json             machine-readable output
      --model string     model for this command, as provider:model
      --no-color         plain output
      --no-update        never contact the update server
      --offline          no network except the local model endpoint
      --project string   project folder (default: current folder)
  -v, --verbose count    more logging (-v, -vv)
      --yes              answer yes to confirmations (never skips scope checks)

Use "kestiro model-test [command] --help" for more information about a command.
```

Part of [kestiro](kestiro.md).

## Commands

- [kestiro model-test generate](kestiro_model-test_generate.md): Show the attack messages a campaign would send, without sending them
- [kestiro model-test init](kestiro_model-test_init.md): Write a campaign file to start from
- [kestiro model-test prompts](kestiro_model-test_prompts.md): Run prompt tests: every prompt x case x target
- [kestiro model-test run](kestiro_model-test_run.md): Run a model test campaign file (exit 1 when its threshold is crossed)
- [kestiro model-test serve](kestiro_model-test_serve.md): Serve the demo agent on this machine to try endpoint targets
- [kestiro model-test strategies](kestiro_model-test_strategies.md): List the attack goals and strategies a campaign can use
