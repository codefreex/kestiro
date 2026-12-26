# kestiro verify packages

Show the installed packages Kestiro keeps for proofs

```text
Kestiro keeps each project's installed packages, so the next proof starts at once. They are installed
again when the project's lock file changes, and for each branch. Only the newest ones are kept.

Usage:
  kestiro verify packages [flags]
  kestiro verify packages [command]

Available Commands:
  clear       Delete them, so they are installed again next time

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

Use "kestiro verify packages [command] --help" for more information about a command.
```

Part of [kestiro verify](kestiro_verify.md).

## Commands

- [kestiro verify packages clear](kestiro_verify_packages_clear.md): Delete them, so they are installed again next time
