# kestiro runtime apps

Connect apps that have the Kestiro library inside

```text
The library runs inside your app. It sees each request and the database, shell, file, web,
template and deserialise calls that the request leads to, so it stops an attack at the call it
reaches and leaves everything else alone. It starts in watch-only mode.

Connect an app here, give it the two settings that are shown, and run kestiro runtime receiver.
If Kestiro is not running, your app goes on working with the last settings.

Usage:
  kestiro runtime apps [flags]
  kestiro runtime apps [command]

Examples:
  kestiro runtime apps add shop --language node
  kestiro runtime apps
  kestiro runtime apps mode shop block

Available Commands:
  add         Connect an app and show the two settings it needs
  mode        Set the mode of one app
  remove      Disconnect an app or a log source
  rules       Give connected apps a newer rule file from Kestiro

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

Use "kestiro runtime apps [command] --help" for more information about a command.
```

Part of [kestiro runtime](kestiro_runtime.md).

## Commands

- [kestiro runtime apps add](kestiro_runtime_apps_add.md): Connect an app and show the two settings it needs
- [kestiro runtime apps mode](kestiro_runtime_apps_mode.md): Set the mode of one app
- [kestiro runtime apps remove](kestiro_runtime_apps_remove.md): Disconnect an app or a log source
- [kestiro runtime apps rules](kestiro_runtime_apps_rules.md): Give connected apps a newer rule file from Kestiro
