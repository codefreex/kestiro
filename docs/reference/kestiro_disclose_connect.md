# kestiro disclose connect

Store your key for a platform (typed, never shown)

```text
Stores your own key in the system keychain. HackerOne needs identifier:token, Intigriti and YesWeHack a token,
GitHub a fine-grained token that may write repository security advisories.

Usage:
  kestiro disclose connect <platform> [flags]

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

Part of [kestiro disclose](kestiro_disclose.md).
