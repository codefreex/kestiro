# kestiro cloud link

Link this machine's Guard to your organization

```text
Link this machine to your organization in Kestiro Cloud. Guard on this machine then
receives "Stop agents" commands within a second, your organization's signed policies and
answers to approval requests, and can send its session history.

Signed in, Kestiro makes a one-time enrollment token for you. On servers and in CI, create
an enrollment token in the console (it lasts 15 minutes) and pass it with --token; no
sign-in is needed then.

Usage:
  kestiro cloud link [flags]

Examples:
  kestiro cloud link
  kestiro cloud link --name build-runner-3 --team payments
  kestiro cloud link --token ket_live_...

Flags:
      --force           link again even if this machine is already linked
      --name string     name for this machine (default: its host name)
      --server string   Kestiro Cloud address
      --team string     team this machine belongs to (team stops and team policies apply)
      --token string    enrollment token from the console (no sign-in needed)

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

Part of [kestiro cloud](kestiro_cloud.md).
