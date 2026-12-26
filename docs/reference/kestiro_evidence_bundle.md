# kestiro evidence bundle

Sign every file in a folder

```text
Sign every file in a folder with your local Kestiro key (created on first use in ~/.kestiro/keys).
The folder must be flat (no sub-folders). A signed evidence file, evidence.dsse.json, is written next to the
other files. Changing, adding or removing any file afterwards makes the proof invalid.

Usage:
  kestiro evidence bundle <folder> [flags]

Examples:
  kestiro evidence bundle ./proof --kind finding-proof --commit $(git rev-parse HEAD)

Flags:
      --commit string            commit to record
      --dirty                    record that the working tree had uncommitted changes
      --kind string              what the proof is about, e.g. finding-proof, recovery, report
      --model-used stringArray   model used to produce the files (repeatable)
      --repo string              repository URL to record
      --scan stringArray         scan id to record (repeatable)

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

Part of [kestiro evidence](kestiro_evidence.md).
