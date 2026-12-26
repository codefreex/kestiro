# kestiro data-health

Find data that contradicts itself

```text
Looks through a recorded PostgreSQL, MySQL or SQLite database for rows that point to nothing, totals that
do not add up, duplicates, impossible dates and amounts below zero, plus your own rules. It only reads.
What follows from the names of columns is said to be a guess.

Usage:
  kestiro data-health [command]

Available Commands:
  add         Check a recorded database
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

Use "kestiro data-health [command] --help" for more information about a command.
```

Part of [kestiro](kestiro.md).

## Commands

- [kestiro data-health add](kestiro_data-health_add.md): Check a recorded database
- [kestiro data-health check](kestiro_data-health_check.md): Check now
- [kestiro data-health list](kestiro_data-health_list.md): List them, with the last result
- [kestiro data-health remove](kestiro_data-health_remove.md): Remove it and close its findings
- [kestiro data-health show](kestiro_data-health_show.md): Show the last result
