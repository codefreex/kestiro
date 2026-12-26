# kestiro cloud login

Sign in to Kestiro Cloud with your browser

```text
Sign in to Kestiro Cloud. Kestiro shows a short code and a web address; open it in a
browser where you are signed in, check that the code matches and approve. Nothing is typed
into this terminal.

Usage:
  kestiro cloud login [flags]

Examples:
  kestiro cloud login
  kestiro cloud login --open
  kestiro cloud login --server https://kestiro.example.com --org acme

Flags:
      --open            open the sign-in page in your browser
      --org string      organization to use after signing in (name, short name or id)
      --server string   Kestiro Cloud address (default: KESTIRO_SERVER, the saved address, or https://api.kestiro.io)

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

Part of [kestiro cloud](kestiro_cloud.md).
