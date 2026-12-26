# kestiro accounts prove

Try from outside whether a mistake is really open

```text
Tries a finding about public storage or an open port the way a stranger would: it opens the public list of
files without signing in, or opens a connection to the port and closes it again. Nothing is changed and no
content is kept. When it works, the finding becomes Confirmed with a signed proof.

It needs an account that you proved to own, for example with kestiro assets add aws:123456789012 and then
kestiro assets verify aws:123456789012.

Usage:
  kestiro accounts prove <finding> [flags]

Examples:
  kestiro accounts prove KST-12
  kestiro accounts prove KST-12 --i-own-this-production-system

Flags:
      --i-own-this-production-system   confirm you own this production system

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

Part of [kestiro accounts](kestiro_accounts.md).
