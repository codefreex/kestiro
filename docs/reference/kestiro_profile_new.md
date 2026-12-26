# kestiro profile new

Write a profile file into the repository

```text
Write a profile file into the repository

Usage:
  kestiro profile new <name> [flags]

Examples:
  kestiro profile new nightly --from deep --budget-usd 30
  kestiro profile new payments --checks code,secrets,deps --instructions "Look at refunds and webhooks first"

Flags:
      --budget-usd float      most a scan may spend on models
      --checks strings        the checks to run, in order: code, secrets, deps, config, ci, ai, mcp, frontend, cms
      --depth string          quick (no model), standard or deep (also the Git history and a longer review)
      --description string    what the profile is for
      --exclude strings       paths to leave out, such as docs/**
      --force                 replace a profile of the same name
      --from string           start from this profile (default "standard")
      --instructions string   what the model review should look at first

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

Part of [kestiro profile](kestiro_profile.md).
