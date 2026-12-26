# kestiro admission policy

Print the policy to start with, or check your own policy file

```text
Print the policy to start with, or check your own policy file

Usage:
  kestiro admission policy [file] [flags]

Examples:
  kestiro admission policy > policy.yaml
  kestiro admission policy policy.yaml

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

Part of [kestiro admission](kestiro_admission.md).
