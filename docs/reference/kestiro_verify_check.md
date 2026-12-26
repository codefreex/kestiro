# kestiro verify check

Check that this project's packages install and its tests run

```text
Installs the project's packages and runs its own tests the way a proof runs: the packages come only
from the project's own registries, and the tests then run with the network off. It needs no model and
costs nothing, so it is a good first step before kestiro verify and kestiro fix.

Examples:
  kestiro verify check
  kestiro verify check --file services/api/app.py
  kestiro verify check -- npm run test:unit

Usage:
  kestiro verify check [-- <test command>] [flags]

Flags:
      --file string        a file of the part of the project to check (for a repository with several projects)
      --image string       container image (default: chosen from the project)
      --isolation string   isolation to use: auto, microvm, gvisor or docker (default "auto")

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

Part of [kestiro verify](kestiro_verify.md).
