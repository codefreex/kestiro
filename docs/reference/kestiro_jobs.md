# kestiro jobs

Find work that stopped halfway, and finish it or take it back

```text
Finds agent sessions that stopped in the middle of changing things, and rows in your database that
started a job and never finished it: paid but not shipped, invoiced but not booked. For each one Kestiro
offers to finish the missing steps or to take the job back. A person approves (kestiro repairs).

Usage:
  kestiro jobs [command]

Available Commands:
  add         Say what a finished job looks like
  check       Check now
  list        List them, with the last result
  remove      Remove it and close its findings
  show        Show the last result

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

Use "kestiro jobs [command] --help" for more information about a command.
```

Part of [kestiro](kestiro.md).

## Commands

- [kestiro jobs add](kestiro_jobs_add.md): Say what a finished job looks like
- [kestiro jobs check](kestiro_jobs_check.md): Check now
- [kestiro jobs list](kestiro_jobs_list.md): List them, with the last result
- [kestiro jobs remove](kestiro_jobs_remove.md): Remove it and close its findings
- [kestiro jobs show](kestiro_jobs_show.md): Show the last result
