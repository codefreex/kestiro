# kestiro backups

Check that backups exist, are safe, and really restore

```text
Asks the questions that matter on a bad day: is there a backup, is it recent, does it survive whoever
takes over the server, and does it restore? The last question is answered by doing it: Kestiro restores
the newest backup into a throwaway database that nothing else can reach, counts and checks the rows,
deletes it, and tells how long it took. That is the proven recovery time.

It works for PostgreSQL and MySQL dumps, folders, S3-compatible storage, and the backups that AWS,
Google Cloud and Azure make by themselves (connect those with kestiro accounts connect).
Restoring a database needs Docker or Podman on this computer.

Usage:
  kestiro backups [command]

Available Commands:
  add         Say where backups are and what you expect of them
  check       Check now
  list        List them, with the last result
  remove      Remove it and close its findings
  show        Show the last result
  test        Restore the newest backup into a throwaway database and measure it
  tested      Write down a restore that you did yourself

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

Use "kestiro backups [command] --help" for more information about a command.
```

Part of [kestiro](kestiro.md).

## Commands

- [kestiro backups add](kestiro_backups_add.md): Say where backups are and what you expect of them
- [kestiro backups check](kestiro_backups_check.md): Check now
- [kestiro backups list](kestiro_backups_list.md): List them, with the last result
- [kestiro backups remove](kestiro_backups_remove.md): Remove it and close its findings
- [kestiro backups show](kestiro_backups_show.md): Show the last result
- [kestiro backups test](kestiro_backups_test.md): Restore the newest backup into a throwaway database and measure it
- [kestiro backups tested](kestiro_backups_tested.md): Write down a restore that you did yourself
