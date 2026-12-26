# kestiro config

Read and change settings, run health checks

```text
Settings live in ~/.kestiro/config.yaml (or the file given with --config).
Names use dots for sections; quote parts that contain dots or colons:

  kestiro config get model.default
  kestiro config set budget.per_day_usd 10
  kestiro config set 'prices."openai:gpt-4.1".input_per_mtok' 2
  kestiro config doctor

Model keys are never stored in settings; use kestiro models connect.

Usage:
  kestiro config [flags]
  kestiro config [command]

Available Commands:
  doctor      Check the setup: folders, settings, key storage, models, Docker, version
  get         Show a setting (or every setting, defaults included)
  set         Change a setting (checked before it is saved)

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

Use "kestiro config [command] --help" for more information about a command.
```

Part of [kestiro](kestiro.md).

## Commands

- [kestiro config doctor](kestiro_config_doctor.md): Check the setup: folders, settings, key storage, models, Docker, version
- [kestiro config get](kestiro_config_get.md): Show a setting (or every setting, defaults included)
- [kestiro config set](kestiro_config_set.md): Change a setting (checked before it is saved)
