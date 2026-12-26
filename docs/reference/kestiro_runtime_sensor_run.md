# kestiro runtime sensor run

Run the host sensor in the foreground

```text
Watch this server until you stop it. By default the sensor records and alerts. With
kestiro runtime layers set host block it also ends the program behind a reverse shell, a crypto
miner, a shell started by a web server, a new root right or an attempt to leave a container. Other
programs are never touched.

Usage:
  kestiro runtime sensor run [flags]

Flags:
      --no-store   show alerts only; do not store them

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

Part of [kestiro runtime sensor](kestiro_runtime_sensor.md).
