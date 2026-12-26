# kestiro cloud org

List your organizations or choose which one to use

```text
List your organizations or choose which one to use

Usage:
  kestiro cloud org [flags]
  kestiro cloud org [command]

Available Commands:
  list        List your organizations
  use         Choose the organization this machine uses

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

Use "kestiro cloud org [command] --help" for more information about a command.
```

Part of [kestiro cloud](kestiro_cloud.md).

## Commands

- [kestiro cloud org list](kestiro_cloud_org_list.md): List your organizations
- [kestiro cloud org use](kestiro_cloud_org_use.md): Choose the organization this machine uses
