# kestiro tripwire listen

Run the listener that tripwires call when touched

```text
Run the tripwire listener. Decoy keys, tokens, rows, documents and AI tools call it when used,
and decoy routes are answered here. Every touch is recorded and raises a top-priority alert on the
configured channels.

It also accepts webhooks at /webhook from other alert sources, for example a cloud audit-log rule
that reports use of a planted key. Webhooks from other machines must be signed (Standard Webhooks);
set the secret with --webhook-secret-env.

Usage:
  kestiro tripwire listen [flags]

Examples:
  kestiro tripwire listen
  kestiro tripwire listen --listen 0.0.0.0:8791 --webhook-secret-env KESTIRO_TRIPWIRE_SECRET

Flags:
      --alert-webhook string              also send alerts to this webhook (signed)
      --alert-webhook-secret-env string   environment variable holding the alert webhook's signing secret
      --listen string                     address to listen on (default "127.0.0.1:8791")
      --webhook-secret-env string         environment variable holding the webhook signing secret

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

Part of [kestiro tripwire](kestiro_tripwire.md).
