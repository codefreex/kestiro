# kestiro packages check

Check packages or a lockfile against the firewall rules

```text
Check one or more packages, or every package pinned in a lockfile. Packages are written as
npm:name@version or pypi:name==version (the version defaults to the latest). Online, the registry
is asked for the release date, install scripts and whether the package exists at all (names an AI
assistant made up do not). With --offline, or for lockfiles, only the local lists are used.
Exits with code 1 when anything would be blocked.

Usage:
  kestiro packages check [package ...] [flags]

Examples:
  kestiro packages check npm:event-stream@3.3.6
  kestiro packages check lodash express@4.19.2
  kestiro packages check pypi:requests==2.32.3 pypi:reqeusts
  kestiro packages check --lockfile package-lock.json --lockfile requirements.txt

Flags:
      --allow string            comma-separated name or name@version entries exempt from the age, script and look-alike checks
      --allow-scripts string    with --block-install-scripts, comma-separated packages allowed to run scripts
      --block-install-scripts   refuse npm releases that run a script when installed
      --block-look-alikes       refuse names that imitate a popular package (otherwise a warning)
      --ecosystem string        npm or pypi for packages written without a prefix
      --fail-closed             refuse a release when its release date cannot be found
      --lockfile strings        check every package in this lockfile (repeatable)
      --min-age duration        hold back releases younger than this (0 turns it off) (default 48h0m0s)
      --osv strings             extra OSV advisory files or folders, e.g. a copy of the OSSF malicious-packages list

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

Part of [kestiro packages](kestiro_packages.md).
