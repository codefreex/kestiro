# kestiro skills registry build

Write the index of a registry folder (then sign it)

```text
Writes index.json for a folder with this layout:

  skills/<id>/<version>/SKILL.md
  guard-policies/<id>/<version>/policy.yaml and policy.json

The same content, number and date always give the same index, so a second
maintainer can build it again, compare and sign.

Usage:
  kestiro skills registry build <folder> [flags]

Flags:
      --days int               how long the index installs content (default 90)
      --issued string          date of the index (default: today); another maintainer gives the same date to build the same index
      --name string            name of the registry (default: the one of the last index)
      --serial int             number of this index (default: one more than the last)
      --withdraw stringArray   withdraw a skill version: <id>@<digest>=<reason> (repeat)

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

Part of [kestiro skills registry](kestiro_skills_registry.md).
