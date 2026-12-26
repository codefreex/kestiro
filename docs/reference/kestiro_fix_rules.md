# kestiro fix rules

Show or change what Kestiro may do with fixes by itself

```text
Without flags it shows the rules of this project. Automatic merging is off until you turn it on, and then a
fix is merged only when every rule is met: a test showed that it works, every check on the code host is green, a
second model gave it at least the score you ask for, the branch is unchanged, and the automation level of the
environment allows it.

In staging and production only package upgrades that change the last number of a version are ever merged, and in
production only with --allow-production. The rules are kept on this computer. Kestiro never reads them from the
repository. A change that allows more needs your own terminal; with --two-person another person has to approve it.

Usage:
  kestiro fix rules [flags]

Examples:
  kestiro fix rules
  kestiro fix rules --auto-merge on --environment staging --kinds patch_upgrades
  kestiro fix rules --auto-merge off

Flags:
      --allow-production     allow it when that is production
      --auto-merge string    merge fixes that meet every rule: on or off
      --environment string   where the main branch is deployed to: lab, staging or production
      --kinds strings        what may be merged: patch_upgrades, upgrades, settings, code
      --max-open int         most pull requests Kestiro may have open by itself
      --min-review float     lowest review score, from 0.9 to 1
      --two-person           another person approves changes that allow more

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
