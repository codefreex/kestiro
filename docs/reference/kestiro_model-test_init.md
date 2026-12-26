# kestiro model-test init

Write a campaign file to start from

```text
Writes kestiro-model-test.yaml: the agents to test, the Guard policy that says what
they must never do, the goals and attack strategies to try, and the threshold
that fails CI. It starts with the built-in demo agent, a deliberately weak
assistant, so you can try a run at once and then point it at your own agent.

Usage:
  kestiro model-test init [flags]

Flags:
      --force           replace an existing file
      --name string     campaign name
  -o, --output string   file to write (default kestiro-model-test.yaml)
      --prompts         also write kestiro-prompt-tests.yaml for kestiro model-test prompts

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
```

Part of [kestiro model-test](kestiro_model-test.md).
