# kestiro disclose resume

End a pause

```text
Ends a pause. A pause that Kestiro started because too few reports were accepted holds for at least 24 hours,
and ending it needs a reason and your passphrase.

Usage:
  kestiro disclose resume <pause> [flags]

Flags:
      --reason string   what changed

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
