# kestiro config doctor

Check the setup: folders, settings, key storage, models, Docker, version

```text
Runs health checks and says how to fix anything wrong. Model checks list each
provider's models, which spends nothing. Exit code 1 means at least one check failed;
warnings do not change the exit code.

Usage:
  kestiro config doctor [flags]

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

Part of [kestiro config](kestiro_config.md).
