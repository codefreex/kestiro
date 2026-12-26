# kestiro packages watch

Open a finding when a new advisory affects a dependency

```text
Check the project's lockfiles against the advisory lists and record a finding for every affected
dependency, with the version that fixes it. Known findings are only marked as seen again. By
default it runs every 30 minutes, downloading fresh lists first, so a new advisory becomes a
finding within the hour. --once runs a single check.

When a version with a fix exists, Kestiro proposes the upgrade as far as the automation level of the
project allows: it only says so, prepares the upgrade and asks you, or opens a draft pull request with the
release notes and the result of your tests. See kestiro fix upgrades. --no-upgrades leaves that out.

Usage:
  kestiro packages watch [flags]

Examples:
  kestiro packages watch --once
  kestiro packages watch --every 30m
  kestiro --offline packages watch --once

Flags:
      --every duration   how often to check (default 30m0s)
      --no-update        do not download fresh lists before checking
      --no-upgrades      only record findings; propose no upgrades
      --once             check once and exit
      --osv strings      extra OSV advisory files or folders

Global Flags:
      --budget float     spending cap for this command in USD (default 5)
      --config string    config file (default ~/.kestiro/config.yaml)
      --json             machine-readable output
      --model string     model for this command, as provider:model
      --no-color         plain output
      --offline          no network except the local model endpoint
      --project string   project folder (default: current folder)
  -v, --verbose count    more logging (-v, -vv)
      --yes              answer yes to confirmations (never skips scope checks)
```

Part of [kestiro packages](kestiro_packages.md).
