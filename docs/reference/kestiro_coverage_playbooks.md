# kestiro coverage playbooks

List and check response playbooks

```text
Lists every playbook with the most each step may do. Limits always apply:
no step acts without a person until an owner signs off on a signed safety
replay of that exact playbook from the last 30 days (the production_raise
block: reason, approved_by, replay_report), in every environment; the
action's own maximum; the environment's maximum (production: Ask first, and
with that sign-off never above Act and tell me); actions that cannot be undone
need a person; critical systems need pre-approval; and each incident has an
impact limit.

Usage:
  kestiro coverage playbooks [flags]

Flags:
      --playbooks string   playbook folder (default ~/.kestiro/coverage/playbooks)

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

Part of [kestiro coverage](kestiro_coverage.md).
