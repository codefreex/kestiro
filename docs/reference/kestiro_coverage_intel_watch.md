# kestiro coverage intel watch

Keep checking for new advisories and open findings and alerts

```text
Keep checking this project's dependencies against the public advisory sources.
Each round updates advisories from the enabled sources (unless --offline),
matches them against your lockfiles, records every affected dependency as a
finding, and raises an alert for each new or newly dangerous match. A flaw
being exploited in the wild is raised to "Act now". By default it runs every
30 minutes, so a new advisory becomes a finding within the hour. --once runs a
single round.

When a version with a fix exists, Kestiro proposes the upgrade as far as the
automation level of the project allows: it only says so, prepares the upgrade
and asks you, or opens a draft pull request with the release notes and the
result of your tests. See kestiro fix upgrades. --no-upgrades leaves that out.

Only package names and versions leave your machine, every source can be turned
off (kestiro coverage intel sources), and with --offline it still matches and
alerts against advisories you imported from a signed bundle.

Usage:
  kestiro coverage intel watch [flags]

Examples:
  kestiro coverage intel watch --once
  kestiro coverage intel watch --every 1h --internet-exposed
  kestiro --offline coverage intel watch --once

Flags:
      --every duration                   how often to check (at least 1m) (default 30m0s)
      --handles-money-or-personal-data   this project handles money or personal data (raises scores)
      --include-dev                      also check development-only dependencies
      --internet-exposed                 this project is reachable from the internet (raises scores)
      --no-upgrades                      only record findings and alerts; propose no upgrades
      --nvd int                          also fetch up to this many CVE records from NVD per round
      --once                             run a single round and stop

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

Part of [kestiro coverage intel](kestiro_coverage_intel.md).
