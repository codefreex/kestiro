# kestiro evidence keys move

Keep the signing key in the system keychain, or in a file

```text
Move the private signing key into the system keychain (Windows Credential
Manager, macOS Keychain, Secret Service on Linux), or back into a file that only
you can read. The key stays the same, so all your proof stays valid.

Keep it in the file when Kestiro signs proof in scheduled jobs or over SSH: the
keychain is often locked there.

Usage:
  kestiro evidence keys move <keychain|file> [flags]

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

Part of [kestiro evidence keys](kestiro_evidence_keys.md).
