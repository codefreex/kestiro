# kestiro guard policy sign

Sign a policy so it can enforce

```text
Sign a policy file with this machine's Kestiro key (kept in ~/.kestiro/keys) and write the signature
next to it as <file>.sig. Only signed policies block calls; any later edit breaks the signature and the
policy falls back to monitor mode until it is signed again. A policy with errors is not signed.

Usage:
  kestiro guard policy sign [file] [flags]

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

Part of [kestiro guard policy](kestiro_guard_policy.md).
