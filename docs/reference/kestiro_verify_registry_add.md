# kestiro verify registry add

Allow a package registry

```text
Allow a package registry

Usage:
  kestiro verify registry add <host or https address> [flags]

Flags:
      --git                also allow reading Git repositories from this host
      --private            the registry has an address inside your own network
      --this-project       allow it for this project only
      --token-env string   environment variable that holds the token
      --token-stdin        read the token from standard input and keep it in the system keychain
      --type string        pypi or go when Kestiro should point pip, uv or go at it (other tools read the address from the project)
      --user string        user name, when the registry wants a name and password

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

Part of [kestiro verify registry](kestiro_verify_registry.md).
