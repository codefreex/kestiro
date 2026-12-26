# kestiro skills install

Install a skill or a Guard policy from a signed registry

```text
Checks the signatures and every file, shows what it is, which tools it asks for and what changes,
and installs it after you agree. A skill starts turned off. Content that is unsigned, changed,
withdrawn or out of date is refused.

Usage:
  kestiro skills install <id> [flags]

Examples:
  kestiro skills install header-review
  kestiro skills install header-review --from team --version 1.2.0
  kestiro skills install no-writes --from team --guard-policy

Flags:
      --digest string    the digest you looked at before (from --show --json); skips the question
      --from string      registry to install from (kestiro skills registry list) (default "kestiro")
      --guard-policy     install a Guard policy instead of a skill
      --show             only show it, install nothing
      --version string   version (default: the newest)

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

Part of [kestiro skills](kestiro_skills.md).
