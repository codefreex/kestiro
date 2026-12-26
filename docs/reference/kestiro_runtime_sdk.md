# kestiro runtime sdk

Show how to add the library that protects an app from inside

```text
The library checks each request and the database, shell, file, web, template and deserialise calls
it leads to. It starts in watch-only mode and lets your app work when Kestiro is not running. It
reports to your own Kestiro only: what it found, with a short piece of the value that led to it.

Usage:
  kestiro runtime sdk [language] [flags]

Examples:
  kestiro runtime sdk
  kestiro runtime sdk python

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

Part of [kestiro runtime](kestiro_runtime.md).
