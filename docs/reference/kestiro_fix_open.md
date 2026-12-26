# kestiro fix open

Open the pull request of a fix that is on a local branch

```text
Publishes the fix on a new branch and opens a draft pull request with the evidence. Kestiro asks first,
and says which repository and which account it uses. It never writes to your default branch or a protected one.

Usage:
  kestiro fix open <finding or fix> [flags]

Examples:
  kestiro fix KST-12 --no-pr
  kestiro fix open KST-12

Flags:
      --ready   open it ready for review instead of as a draft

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

Part of [kestiro fix](kestiro_fix.md).
