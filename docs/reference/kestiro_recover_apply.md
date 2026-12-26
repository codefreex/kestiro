# kestiro recover apply

Apply a recovery in one transaction, after a person approves it

```text
Applies the recovery shown by preview. Kestiro saves a snapshot of every row it changes, writes
everything in one transaction per database, checks the result and rolls back if any check fails.

--approve lets the person at this terminal approve. Without it, Kestiro creates an approval request
that a person answers with kestiro guard approvals approve <request> (or from their phone or Slack),
then you run apply again with --approval <request>. Approvals are bound to the exact plan: if the data
changes in between, preview again.

Usage:
  kestiro recover apply <session>... (--approve | --approval <request>) [flags]

Flags:
      --agent string         the agent's name, used in the suggested Guard rule
      --approval string      an approved request id
      --approve              approve the recovery yourself (needs an interactive terminal)
      --choose stringArray   choice for a row: ROW=keep|original|agent|skip (repeatable)
      --plan string          the plan fingerprint you reviewed; apply refuses if the plan changed
      --source string        only this captured database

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

Part of [kestiro recover](kestiro_recover.md).
