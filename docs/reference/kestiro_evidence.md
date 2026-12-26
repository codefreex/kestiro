# kestiro evidence

Bundle and verify signed proof

```text
Signed proof lets anyone check, offline, that a set of files (logs, requests, test output, reports) is
exactly what Kestiro produced. "bundle" signs every file in a folder with your local Kestiro key;
"verify" checks a folder and exits 0 when it is valid, 1 when it is not, and 2 when it cannot be decided
(for example when no trusted key is available).

Usage:
  kestiro evidence [command]

Available Commands:
  bundle      Sign every file in a folder
  key         Show your public signing key so others can check your proof
  keys        List, replace, revoke and publish the keys that sign proof
  verify      Check signed proof offline (exit 0 valid, 1 invalid, 2 cannot decide)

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

Use "kestiro evidence [command] --help" for more information about a command.
```

Part of [kestiro](kestiro.md).

## Commands

- [kestiro evidence bundle](kestiro_evidence_bundle.md): Sign every file in a folder
- [kestiro evidence key](kestiro_evidence_key.md): Show your public signing key so others can check your proof
- [kestiro evidence keys](kestiro_evidence_keys.md): List, replace, revoke and publish the keys that sign proof
- [kestiro evidence verify](kestiro_evidence_verify.md): Check signed proof offline (exit 0 valid, 1 invalid, 2 cannot decide)
