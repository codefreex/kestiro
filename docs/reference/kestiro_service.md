# kestiro service

Keep watching when the console is closed

```text
Install a background service for this user account. It runs scheduled jobs,
checks for new advisories, checks registered assets from the outside, records
the daily health score and removes old change history. It needs no
administrator rights where the operating system allows a per-user service.

Twice a minute it asks every registered and verified web address whether it
answers. When one goes down it opens a finding and tells you through your
alert channels, once, and once more when it is back. Certificates and mail
records are compared with the last check every 6 hours.

Jobs still run only after a person reviewed them. Stop agents still stops
every agent within a second.

Usage:
  kestiro service [flags]
  kestiro service [command]

Available Commands:
  install     Install and start the background service for this user
  run         Run the background worker until stopped
  status      Show whether the background service is installed and running
  uninstall   Stop and remove the background service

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

Use "kestiro service [command] --help" for more information about a command.
```

Part of [kestiro](kestiro.md).

## Commands

- [kestiro service install](kestiro_service_install.md): Install and start the background service for this user
- [kestiro service run](kestiro_service_run.md): Run the background worker until stopped
- [kestiro service status](kestiro_service_status.md): Show whether the background service is installed and running
- [kestiro service uninstall](kestiro_service_uninstall.md): Stop and remove the background service
