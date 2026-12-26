# kestiro fix upgrades

Propose safe versions of vulnerable packages, as far as your automation level allows

```text
Looks at the open findings about packages and prepares the smallest version without a known flaw: it reads
the release notes, changes the manifest and the lock file, and runs your tests in isolation.

What happens then depends on the automation level of the environment that your main branch goes to (Settings in
the console, or kestiro fix rules --environment). Suggest shows what to do. Ask first prepares the upgrade and
waits for an approval. Act and tell me opens a draft pull request. The package and advisory watchers do the same
when a new flaw is published.

Usage:
  kestiro fix upgrades [finding]... [flags]

Flags:
      --at-most int   the most upgrades to prepare in one run (default 5)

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
