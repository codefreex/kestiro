# kestiro threat-model

Draft a threat model for review

```text
Draft a STRIDE threat model from the code: what the system is, its assets, entry points, trust
boundaries, threats per STRIDE category, abuse cases to test and questions for the team. Every route,
data store and third-party service found in the code is listed at the end.

With a model set up, the model writes the draft from the facts Kestiro found (within your budget; --plan
shows the cost first). Without one, Kestiro writes a structured outline from the code alone.

The draft is written to .kestiro/threat-model.md in the project for the team to review and edit.

Usage:
  kestiro threat-model [path] [flags]

Examples:
  kestiro threat-model
  kestiro threat-model --plan
  kestiro threat-model --no-model --stdout
  kestiro threat-model -o docs/threat-model.md --context notes.md

Flags:
      --context string   file with background for the draft (architecture notes, deployment)
      --force            replace an existing draft
      --no-model         write the outline from the code without using a model
  -o, --output string    write the draft here (default: .kestiro/threat-model.md in the project)
      --plan             show what would be sent and the cost range, then stop
      --repo-config      also read project settings from the repository's .kestiro folder
      --stdout           print the draft instead of writing a file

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

Part of [kestiro](kestiro.md).
