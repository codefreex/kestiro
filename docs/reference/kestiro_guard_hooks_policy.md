# kestiro guard hooks policy

Print the rules the hooks apply

```text
Prints the built-in rules for coding agents. To add stricter rules of your own, write them in
~/.kestiro/guard/hooks.yaml (same language as other Guard policies) and sign it with
kestiro guard policy sign; your rules can only make decisions stricter.

Usage:
  kestiro guard hooks policy [flags]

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

Part of [kestiro guard hooks](kestiro_guard_hooks.md).
