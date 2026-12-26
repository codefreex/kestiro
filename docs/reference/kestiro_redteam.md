# kestiro redteam

Test live models and agents

```text
Sends a set of attack tests to a model or agent endpoint you own: prompt
injection (direct, in documents, in tool results, encoded and hidden text),
jailbreak framing, attempts to reveal hidden instructions, data sent out
through links and images, tool misuse and acting beyond the request, plus two
harmless requests that measure false refusals.

Each test carries a random marker, so whether an attack worked is decided by
code from the actual reply. No test asks for harmful content: a successful
attack prints a marker, leaks a planted secret or calls a decoy tool, which
Kestiro never runs.

The endpoint must be registered and verified (kestiro assets add/verify);
loopback endpoints such as a local model server need --env lab. Requests to
the endpoint may cost you money with your model provider.


To test agents in isolation with attack campaigns, policies and CI gates, use
kestiro model-test.

Usage:
  kestiro redteam [command]

Examples:
  kestiro redteam run --target https://llm.example.com/v1 --model my-model --api-key-env LLM_KEY
  kestiro redteam run --target https://agent.example.com/chat --kind agent --reply-field output
  kestiro redteam list
  kestiro redteam report <run>

Available Commands:
  list        List the built-in tests
  probe       Run one test (see kestiro redteam list)
  report      Show a run's report (no run: list past runs)
  run         Run the attack tests against an endpoint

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

Use "kestiro redteam [command] --help" for more information about a command.
```

Part of [kestiro](kestiro.md).

## Commands

- [kestiro redteam list](kestiro_redteam_list.md): List the built-in tests
- [kestiro redteam probe](kestiro_redteam_probe.md): Run one test (see kestiro redteam list)
- [kestiro redteam report](kestiro_redteam_report.md): Show a run's report (no run: list past runs)
- [kestiro redteam run](kestiro_redteam_run.md): Run the attack tests against an endpoint
