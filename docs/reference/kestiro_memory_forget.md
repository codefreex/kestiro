# kestiro memory forget

Forget an entry or a remembered decision, or all fix memory of this project

```text
Forgets one fix memory entry (mem_...) or one remembered decision (pat_...).
Forgetting a decision re-opens the findings it decided that still carry that
decision. --all-entries forgets every fix memory entry learned in this project
(needs --yes); remembered decisions are kept.

Usage:
  kestiro memory forget <id> | --all-entries [flags]

Flags:
      --all-entries   forget every fix memory entry of this project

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

Part of [kestiro memory](kestiro_memory.md).
