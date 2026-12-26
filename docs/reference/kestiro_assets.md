# kestiro assets

Register and verify the assets you own

```text
Kestiro only runs live tests against systems you own. Register a domain,
host, web address, cloud account, database, store or AI agent, then prove
ownership with a DNS TXT record or a file on the website. Proof is checked
again every 30 days; if the record or file is removed, testing stops.

Loopback and private addresses can only be tested as a local lab
registered on this machine (--env lab). Cloud metadata addresses are never
tested.

Usage:
  kestiro assets [command]

Examples:
  kestiro assets add https://staging.example.com --env staging
  kestiro assets verify staging.example.com
  kestiro assets list
  kestiro assets check https://staging.example.com/login

Available Commands:
  add         Register an asset you own
  check       Show whether a target may be tested, and where traffic would go
  list        Show registered assets and whether they are verified
  remove      Remove an asset; it can no longer be tested
  verify      Prove ownership of an asset (DNS record, website file or cloud role)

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

Use "kestiro assets [command] --help" for more information about a command.
```

Part of [kestiro](kestiro.md).

## Commands

- [kestiro assets add](kestiro_assets_add.md): Register an asset you own
- [kestiro assets check](kestiro_assets_check.md): Show whether a target may be tested, and where traffic would go
- [kestiro assets list](kestiro_assets_list.md): Show registered assets and whether they are verified
- [kestiro assets remove](kestiro_assets_remove.md): Remove an asset; it can no longer be tested
- [kestiro assets verify](kestiro_assets_verify.md): Prove ownership of an asset (DNS record, website file or cloud role)
