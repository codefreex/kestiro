# kestiro models set

Choose the model for a task

```text
Choose which model Kestiro uses.

  default    used when a task has no model of its own
  verifier   reviews another model's work (verify and judge); best from a different provider
  local      used with --offline
  fallbacks  comma-separated list tried in order when a model fails
  review, fix, verify, judge, plan, triage, summarize, pentest, redteam, threat-model, tasks
             a model for that task only

Examples:
  kestiro models set default anthropic:claude-sonnet-5-5
  kestiro models set fix openai:gpt-6-luna
  kestiro models set fallbacks mistral:mistral-large,ollama:qwen3-coder

Usage:
  kestiro models set <default|verifier|local|fallbacks|task> <provider:model[,provider:model...]> [flags]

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

Part of [kestiro models](kestiro_models.md).
