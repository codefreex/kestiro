# kestiro verify registry

Allow a private package registry for proofs and fixes

```text
Kestiro installs a project's packages from the public registries of its language only. Add your own
registry here when a project needs one. Its token stays outside the isolated run: Kestiro adds it to
requests for that host itself, so the project's code never sees it.

Examples:
  kestiro verify registry add npm.corp.example --private --token-env NPM_TOKEN
  kestiro verify registry add https://pypi.corp.example/simple --type pypi --user bot --token-stdin
  kestiro verify registry list
  kestiro verify registry remove npm.corp.example

Usage:
  kestiro verify registry [flags]
  kestiro verify registry [command]

Available Commands:
  add         Allow a package registry
  list        Show the registries you allowed
  remove      Stop allowing a registry and forget its token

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

Use "kestiro verify registry [command] --help" for more information about a command.
```

Part of [kestiro verify](kestiro_verify.md).

## Commands

- [kestiro verify registry add](kestiro_verify_registry_add.md): Allow a package registry
- [kestiro verify registry list](kestiro_verify_registry_list.md): Show the registries you allowed
- [kestiro verify registry remove](kestiro_verify_registry_remove.md): Stop allowing a registry and forget its token
