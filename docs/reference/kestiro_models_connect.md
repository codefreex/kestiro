# kestiro models connect

Store your key for a provider, or add an OpenAI-compatible server

```text
Store a provider key in the system keychain. You are asked for the key with
the input hidden; it can also be piped in (echo "$KEY" | kestiro models connect openai).
Keys are never accepted as command-line arguments and never written in plain text.

On machines without a keychain (servers, CI), set KESTIRO_KEY_PASSPHRASE to keep keys
in an encrypted file instead, or provide the provider's usual environment variable
(ANTHROPIC_API_KEY, OPENAI_API_KEY, GEMINI_API_KEY, MISTRAL_API_KEY) at run time.

Examples:
  kestiro models connect anthropic
  kestiro models connect ollama
  kestiro models connect gpubox --base-url http://10.0.0.5:8000/v1 --no-key
  kestiro models connect kestiro-cloud   (Kestiro AI credits; needs kestiro cloud login)

Usage:
  kestiro models connect <provider> [flags]

Flags:
      --base-url string   server address, e.g. http://127.0.0.1:11434/v1
      --keep-models       kestiro-cloud: add Kestiro AI credits as a provider but keep routing tasks with your own model settings
      --kind string       API type for a provider you name yourself: openai-compatible (default), anthropic, openai, gemini or mistral
      --no-key            the server needs no key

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
