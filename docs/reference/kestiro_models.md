# kestiro models

Connect and test model providers

```text
Kestiro works with your own model key. Keys are kept in your system keychain
(or an encrypted file on machines without one) and are never written in plain text.

Supported providers: anthropic, openai, google (alias gemini), mistral, and any
OpenAI-compatible server such as ollama, vllm and llamacpp, or your own name.

Or use Kestiro AI credits from your Kestiro Cloud organization instead of your own
key: kestiro models connect kestiro-cloud (uses your Kestiro Cloud sign-in).

Usage:
  kestiro models [flags]
  kestiro models [command]

Available Commands:
  connect     Store your key for a provider, or add an OpenAI-compatible server
  disconnect  Remove a stored provider key
  list        Show providers, which have keys, and which models each task uses
  set         Choose the model for a task
  test        Check that providers answer; with provider:model, send a tiny test prompt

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

Use "kestiro models [command] --help" for more information about a command.
```

Part of [kestiro](kestiro.md).

## Commands

- [kestiro models connect](kestiro_models_connect.md): Store your key for a provider, or add an OpenAI-compatible server
- [kestiro models disconnect](kestiro_models_disconnect.md): Remove a stored provider key
- [kestiro models list](kestiro_models_list.md): Show providers, which have keys, and which models each task uses
- [kestiro models set](kestiro_models_set.md): Choose the model for a task
- [kestiro models test](kestiro_models_test.md): Check that providers answer; with provider:model, send a tiny test prompt
