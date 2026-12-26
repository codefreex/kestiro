# kestiro skills registry add

Trust a registry and its maintainers' keys

```text
Trust a registry and its maintainers' keys

Usage:
  kestiro skills registry add <name> <https-address | folder> [flags]

Examples:
  kestiro skills registry add team https://skills.example.com/v1 --key <public key 1> --key <public key 2>

Flags:
      --key stringArray   base64 Ed25519 public key of a maintainer you trust (repeat)
      --need int          how many of them have to sign (default: two, or one if you give one key)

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

Part of [kestiro skills registry](kestiro_skills_registry.md).
