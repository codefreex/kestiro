# kestiro runtime apps add

Connect an app and show the two settings it needs

```text
Connect an app and show the two settings it needs

Usage:
  kestiro runtime apps add <name> [flags]

Flags:
      --language string       show the steps for node, python, php, go, java, dotnet or ruby
      --receiver-url string   address where the app reaches kestiro runtime receiver (default "http://127.0.0.1:7415")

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

Part of [kestiro runtime apps](kestiro_runtime_apps.md).
