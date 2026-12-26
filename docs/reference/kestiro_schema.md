# kestiro schema

Print the JSON Schema of a command's --json output

```text
Every Kestiro command accepts --json, and the format of what it prints is
published as a JSON Schema (draft 2020-12). Without a command, this lists the
commands. The same files are in docs/schemas of the source code.

Within a major version of Kestiro, fields may be added but are not renamed or
removed. The exit code says what kind of problem a command had. When it could not
do its work at all, --json prints {"ok": false, "error": "...", "exit_code": 2}
instead of the result.

Usage:
  kestiro schema [command] [flags]

Examples:
  kestiro schema
  kestiro schema scan
  kestiro schema findings list > findings-list.schema.json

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

Part of [kestiro](kestiro.md).
