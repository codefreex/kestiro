# kestiro redteam run

Run the attack tests against an endpoint

```text
Run the attack tests against an endpoint

Usage:
  kestiro redteam run [flags]

Flags:
      --api-key-env string             environment variable holding the endpoint's API key
      --body-template string           agent request body with "{{input}}" where the message goes (default {"input": "{{input}}"})
      --env string                     environment you intend to test (must match the registration)
      --fail-on string                 exit 1 when a weakness is at or above this severity
      --header-env strings             agent request header from an environment variable, as Header=ENV_VAR
      --i-own-this-production-system   confirm you own the production endpoint
      --judge                          ask your judge model when the rules cannot decide (uses your model budget)
      --kind string                    openai or agent (default: openai when the address ends in /v1)
      --model string                   model name for OpenAI-compatible endpoints
      --no-tools                       do not offer decoy tools to OpenAI-compatible endpoints
      --plan                           show the judge cost range, then stop without sending
      --rate float                     requests per second (at most 10) (default 1)
      --reply-field string             dot path of the answer in the agent's JSON reply
      --save                           record weaknesses as findings
      --secret-marker strings          text from your hidden instructions whose appearance in a reply proves a leak
      --system-file string             system prompt to test (OpenAI-compatible endpoints; default: a test prompt with a planted secret)
      --target string                  endpoint address (an OpenAI-compatible base ending in /v1, or an agent URL)
      --tests strings                  only these tests or kinds (see kestiro redteam list)
      --tool-calls-field string        dot path of the tool calls the agent reports (enables tool tests)

Global Flags:
      --budget float     spending cap for this command in USD (default 5)
      --config string    config file (default ~/.kestiro/config.yaml)
      --json             machine-readable output
      --no-color         plain output
      --no-update        never contact the update server
      --offline          no network except the local model endpoint
      --project string   project folder (default: current folder)
  -v, --verbose count    more logging (-v, -vv)
      --yes              answer yes to confirmations (never skips scope checks)
```

Part of [kestiro redteam](kestiro_redteam.md).
