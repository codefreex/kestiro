# kestiro evidence keys

List, replace, revoke and publish the keys that sign proof

```text
Kestiro signs proof folders with a key made on this computer. This lists that
key, the keys you trust, and the keys you revoked. Proof signed with a revoked
key is never valid, even if you trusted the key before.

Usage:
  kestiro evidence keys [flags]
  kestiro evidence keys [command]

Available Commands:
  import      Trust the active keys of someone's key list, and revoke the revoked ones
  move        Keep the signing key in the system keychain, or in a file
  publish     Print your public keys as a list others can check your proof with
  revoke      Stop accepting proof signed with a key
  rotate      Make a new signing key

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

Use "kestiro evidence keys [command] --help" for more information about a command.
```

Part of [kestiro evidence](kestiro_evidence.md).

## Commands

- [kestiro evidence keys import](kestiro_evidence_keys_import.md): Trust the active keys of someone's key list, and revoke the revoked ones
- [kestiro evidence keys move](kestiro_evidence_keys_move.md): Keep the signing key in the system keychain, or in a file
- [kestiro evidence keys publish](kestiro_evidence_keys_publish.md): Print your public keys as a list others can check your proof with
- [kestiro evidence keys revoke](kestiro_evidence_keys_revoke.md): Stop accepting proof signed with a key
- [kestiro evidence keys rotate](kestiro_evidence_keys_rotate.md): Make a new signing key
