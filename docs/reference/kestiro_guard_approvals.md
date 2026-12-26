# kestiro guard approvals

List, approve and deny agent calls waiting for approval

```text
Calls that need approval wait here. A request nobody answers is denied when it expires.
Approving needs an interactive terminal, so an agent running commands for you cannot approve its own calls.
Requests that move money, write a recovery or rotate a key also need your confirmation passphrase (kestiro guard devices).

Usage:
  kestiro guard approvals [flags]
  kestiro guard approvals [command]

Available Commands:
  approve     Approve a held call
  deny        Deny a held call

Flags:
      --all   include answered and expired requests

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

Use "kestiro guard approvals [command] --help" for more information about a command.
```

Part of [kestiro guard](kestiro_guard.md).

## Commands

- [kestiro guard approvals approve](kestiro_guard_approvals_approve.md): Approve a held call
- [kestiro guard approvals deny](kestiro_guard_approvals_deny.md): Deny a held call
