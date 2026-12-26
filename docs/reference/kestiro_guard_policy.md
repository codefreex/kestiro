# kestiro guard policy

Check, sign and show Guard policies

```text
Guard policies are YAML files. Rules are checked top to bottom and the first match decides; when no
rule matches, read tools are allowed and write tools need approval. A policy that is not signed by a key
this machine trusts runs in monitor mode only. A central policy (from Kestiro Cloud or your team) and your
local policy combine so that the local one can only make decisions stricter.

Usage:
  kestiro guard policy [command]

Available Commands:
  lint        Check a policy for mistakes
  schema      Print the policy JSON Schema (for editors)
  show        Show the policy Guard is using
  sign        Sign a policy so it can enforce
  test        Show what Guard would decide for a call, without running it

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

Use "kestiro guard policy [command] --help" for more information about a command.
```

Part of [kestiro guard](kestiro_guard.md).

## Commands

- [kestiro guard policy lint](kestiro_guard_policy_lint.md): Check a policy for mistakes
- [kestiro guard policy schema](kestiro_guard_policy_schema.md): Print the policy JSON Schema (for editors)
- [kestiro guard policy show](kestiro_guard_policy_show.md): Show the policy Guard is using
- [kestiro guard policy sign](kestiro_guard_policy_sign.md): Sign a policy so it can enforce
- [kestiro guard policy test](kestiro_guard_policy_test.md): Show what Guard would decide for a call, without running it
