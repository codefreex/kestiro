# kestiro usage-data

Choose whether to share anonymous usage data (off by default)

```text
Kestiro sends no usage data unless you turn it on here. When it is on, Kestiro
sends once a day which commands ran (the name only, such as "scan"), whether
they worked, roughly how long they took, the Kestiro version and your
operating system, with a random id that you can delete by turning it off.

It never sends arguments, file or project names, code or findings.
"kestiro usage-data show" prints exactly what would be sent. --offline and
DO_NOT_TRACK=1 always turn it off.

Usage:
  kestiro usage-data [flags]
  kestiro usage-data [command]

Available Commands:
  off         Stop sharing usage data and delete the random id
  on          Share anonymous usage data
  show        Show the setting and exactly what is sent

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

Use "kestiro usage-data [command] --help" for more information about a command.
```

Part of [kestiro](kestiro.md).

## Commands

- [kestiro usage-data off](kestiro_usage-data_off.md): Stop sharing usage data and delete the random id
- [kestiro usage-data on](kestiro_usage-data_on.md): Share anonymous usage data
- [kestiro usage-data show](kestiro_usage-data_show.md): Show the setting and exactly what is sent
